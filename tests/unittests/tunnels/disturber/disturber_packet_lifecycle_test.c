/*
 * Covers: disturber packet lifecycle; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseUpstreamFinishSuppressesScheduledDelayedPayload, caseDownstreamFinishSettlesHeldPayload,
 * caseUpstreamFinishSuppressesQueuedDownstreamReflection,
 * caseDownstreamFinishSuppressesQueuedUpstreamReflection, caseWorkerStopSettlesPacketStateOnOwnerWorker,
 * caseWorkerStopAllowsFinalizedStreamOnlySlot, caseValidNormalLineInPacketChainKeepsNormalFinishRole,
 * caseFinalizedPacketGeometryAborts; the driver lists the remaining cases
 * CTest: waterwall.disturber_packet_lifecycle_unit
 */
/*
 * Disturber packet-line and borrowed normal-line lifecycle coverage.
 *
 * Disturber is a transparent packet transform.  A packet Finish must travel in
 * the same direction, retained out-of-order traffic must be settled, and a
 * delayed task admitted before Finish must not later publish toward the closed
 * side.  Packet line state is also worker-affine and must be drained by that
 * worker without destroying the chain-owned line.
 */
#include "Disturber/structure.h"

#include "fixtures/dispatch_timers.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"
#include "wfrand.h"

enum
{
    kDisturberTestWorkerCount = 2,
    kDisturberTestLargeBuffer = 8192,
    kDisturberTestSmallBuffer = 1024,
};

typedef struct disturber_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *disturber;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    node_t           node;
    line_t         **packet_lines;
} disturber_fixture_t;

static void fixtureUpstreamInit(tunnel_t *t, line_t *line)
{
    disturber_lstate_t *ls = lineGetState(line, t->prev);
    twfRequire(ls->upstream.publication_open && ls->downstream.publication_open,
               "upstream Init called out before opening publication");
    twfNextInit(t, line);
}

static void fixtureDownstreamInit(tunnel_t *t, line_t *line)
{
    disturber_lstate_t *ls = lineGetState(line, t->next);
    twfRequire(ls->upstream.publication_open && ls->downstream.publication_open,
               "downstream Init called out before opening publication");
    twfPrevInit(t, line);
}

static void fixtureBuildChain(disturber_fixture_t *fixture, bool packet)
{
    memoryZero(fixture, sizeof(*fixture));
    tosWorkerEnvSetup(&fixture->env, kDisturberTestWorkerCount, kDisturberTestLargeBuffer, kDisturberTestSmallBuffer);

    fixture->prev      = twfCreatePrevTunnel(&fixture->trace);
    fixture->node.type = (char *) "Disturber";
    fixture->disturber = disturberTunnelCreate(&fixture->node);
    fixture->next      = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->disturber != NULL, "failed to create the Disturber tunnel");
    fixture->prev->fnInitD = fixtureDownstreamInit;
    fixture->next->fnInitU = fixtureUpstreamInit;
    tunnelBind(fixture->prev, fixture->disturber);
    tunnelBind(fixture->disturber, fixture->next);

    tunnel_t *path[]      = {fixture->prev, fixture->disturber, fixture->next};
    fixture->chain        = twfChainCreateForWorkers(path, ARRAY_SIZE(path), packet, kDisturberTestWorkerCount);
    fixture->packet_lines = fixture->chain->packet_lines;

    disturber_tstate_t *state = tunnelGetState(fixture->disturber);
    state->disturb_upstream   = true;
    state->disturb_downstream = true;
}

static void fixtureSetup(disturber_fixture_t *fixture)
{
    fixtureBuildChain(fixture, true);
    for (wid_t wid = 0; wid < kDisturberTestWorkerCount; ++wid)
    {
        const wid_t previous_wid = tosSetCurrentWorker(wid);
        tunnelNextUpstreamInit(fixture->prev, fixture->packet_lines[wid]);
        discard tosSetCurrentWorker(previous_wid);
    }
    memoryZero(&fixture->trace, sizeof(fixture->trace));
}

static void fixtureReinitializeLineState(disturber_fixture_t *fixture, line_t *line)
{
    const wid_t previous_wid = tosSetCurrentWorker(lineGetWID(line));
    tunnelNextUpstreamInit(fixture->prev, line);
    discard tosSetCurrentWorker(previous_wid);
}

static line_t *fixtureNormalLine(disturber_fixture_t *fixture)
{
    line_t *line = twfObservedLine(fixture->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportUdp);
    tunnelNextUpstreamInit(fixture->prev, line);
    return line;
}

static void fixtureTeardown(disturber_fixture_t *fixture)
{
    /* Production onWorkerStop drains packet state before tunnel Destroy, while
     * the chain-owned packet lines remain published. Mirror that order here:
     * Destroy verifies those live lines and must never inspect freed fixture
     * line memory. */
    for (wid_t wid = 0; wid < kDisturberTestWorkerCount; ++wid)
    {
        const wid_t previous_wid = tosSetCurrentWorker(wid);
        disturberTunnelOnWorkerStop(fixture->disturber, wid);
        line_t *line = fixture->packet_lines[wid];
        if (line != NULL)
        {
            twfRequire(lineIsAlive(line) && twfLineRefCount(line) == 1, "packet line not ready for chain teardown");
            twfRequireLineStateZeroed(line, fixture->disturber, "packet Stop retained Disturber state");
        }
        discard tosSetCurrentWorker(previous_wid);
    }
    disturberTunnelDestroy(fixture->disturber, wwLifecycleProcessShutdown());
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool),
                       fixture->chain->contains_packet_node ? kDisturberTestWorkerCount : 0,
                       "expected only the packet lines to remain checked out");
    tunnelchainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    tunnelDestroy(fixture->prev);
    tosWorkerEnvTeardown(&fixture->env);
}

static sbuf_t *fixturePayload(line_t *line, uint8_t value)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = value;
    return buf;
}

typedef enum disturber_pending_kind_e
{
    kDisturberPendingDelay,
    kDisturberPendingDuplicate,
    kDisturberPendingReorder,
} disturber_pending_kind_e;

typedef enum disturber_normal_finish_e
{
    kDisturberNormalNoFinish,
    kDisturberNormalUpstreamFinish,
    kDisturberNormalDownstreamFinish,
} disturber_normal_finish_e;

static void caseNormalPendingOutput(disturber_pending_kind_e pending, disturber_normal_finish_e finish)
{
    char name[128];
    snprintf(name,
             sizeof(name),
             "disturber borrowed normal output kind %u, Finish %u",
             (unsigned) pending,
             (unsigned) finish);
    twfSetCase(name);
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    disturber_tstate_t *state = tunnelGetState(fixture.disturber);
    switch (pending)
    {
    case kDisturberPendingDelay:
        state->chance_payload_delay = 100;
        state->delay_min_ms         = 1;
        state->delay_max_ms         = 1;
        break;
    case kDisturberPendingDuplicate:
        state->chance_payload_duplication = 100;
        break;
    case kDisturberPendingReorder:
        state->chance_payload_out_of_order = 100;
        break;
    }

    line_t *line = fixtureNormalLine(&fixture);
    twfRequire(! disturberIsWorkerPacketLine(fixture.disturber, line), "normal fixture became a packet line");
    twfRequireEqualU32(fixture.trace.next_init, 1, "upstream Init did not reach next");
    const uint32_t refs_before = twfLineRefCount(line);

    tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, UINT8_C(0x91)));
    tunnelPrevDownstreamPayload(fixture.next, line, fixturePayload(line, UINT8_C(0x92)));
    if (pending == kDisturberPendingReorder)
    {
        twfRequireEqualU32(fixture.trace.next_payload, 0, "reorder did not retain its first upstream payload");
        twfRequireEqualU32(fixture.trace.prev_payload, 0, "reorder did not retain its first downstream payload");
        tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, UINT8_C(0x93)));
        tunnelPrevDownstreamPayload(fixture.next, line, fixturePayload(line, UINT8_C(0x94)));
    }

    const uint32_t immediate = pending == kDisturberPendingDelay ? 0 : 1;
    twfRequireEqualU32(fixture.trace.next_payload, immediate, "upstream scheduled output ran inline");
    twfRequireEqualU32(fixture.trace.prev_payload, immediate, "downstream scheduled output ran inline");
    twfRequireEqualU32(twfLineRefCount(line), refs_before + 2, "pending output did not retain both task references");
    if (pending == kDisturberPendingDelay)
    {
        twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 2, "both delayed tasks were not armed");
    }

    if (finish == kDisturberNormalUpstreamFinish)
    {
        tunnelCloseFrom(fixture.prev, line);
    }
    else if (finish == kDisturberNormalDownstreamFinish)
    {
        tunnelCloseFrom(fixture.next, line);
    }
    if (finish != kDisturberNormalNoFinish)
    {
        twfRequireLineStateZeroed(line, fixture.disturber, "normal Finish did not zero all Disturber state");
        twfRequireEqualU32(twfLineRefCount(line), 3, "Finish settled scheduler-owned tasks early");
    }
    twfRequire(lineIsAlive(line) == (finish == kDisturberNormalNoFinish), "incorrect normal retirement");

    wwSleepMS(20);
    tosPumpWorker(&fixture.env, 0);

    const uint32_t expected = immediate + (finish == kDisturberNormalNoFinish ? 1 : 0);
    twfRequireEqualU32(fixture.trace.next_payload, expected, "queued upstream output crossed normal Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, expected, "queued downstream output crossed normal Finish");
    twfRequireEqualU32(fixture.trace.next_finish,
                       finish == kDisturberNormalUpstreamFinish ? 1 : 0,
                       "upstream Finish count includes a missing, reflected, or late callback");
    twfRequireEqualU32(fixture.trace.prev_finish,
                       finish == kDisturberNormalDownstreamFinish ? 1 : 0,
                       "downstream Finish count includes a missing, reflected, or late callback");
    twfRequireEqualU32(twfLineRefCount(line),
                       finish == kDisturberNormalNoFinish ? refs_before : 1,
                       "pending output leaked a task reference");
    twfRequireNoLeakedBuffers();
    /* Event-loop reads also use the ledger. Every acquisition must settle;
     * duplicate mode additionally creates exactly two non-pool buffers. */
    twfRequireEqualU32(g_twf_buffers.total_recycled,
                       g_twf_buffers.total_acquired + (pending == kDisturberPendingDuplicate ? 2 : 0),
                       "normal scheduled output did not settle every buffer exactly once");
    tosRequireNoProcessApiCall();
    if (finish != kDisturberNormalNoFinish)
    {
        twfRequireLineStateZeroed(line, fixture.disturber, "late output changed retired normal state");
    }
    else
    {
        tunnelCloseFrom(fixture.prev, line);
    }
    twfReleaseObservedLine(line);
    fixtureTeardown(&fixture);
}

static void caseOwnerRetiresBeforeDelayedOutput(void)
{
    twfSetCase("disturber normal owner retires before delayed output");
    tosResetProcessApi(true);
    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    disturber_tstate_t *state   = tunnelGetState(fixture.disturber);
    state->chance_payload_delay = 100;
    state->delay_min_ms         = 1;
    state->delay_max_ms         = 1;

    line_t *line = fixtureNormalLine(&fixture);
    twfRequire(! disturberIsWorkerPacketLine(fixture.disturber, line), "owner fixture became a packet line");
    tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, UINT8_C(0x95)));
    tunnelPrevDownstreamPayload(fixture.next, line, fixturePayload(line, UINT8_C(0x96)));
    tunnelCloseFrom(fixture.next, line);
    twfRequireLineStateZeroed(line, fixture.disturber, "normal Finish did not zero state before owner destruction");

    twfRequire(! lineIsAlive(line), "Finish left the creator attached");
    wwSleepMS(20);
    tosPumpWorker(&fixture.env, 0);

    twfRequire(! lineIsAlive(line), "scheduler revived the owner's destroyed normal line");
    twfRequireEqualU32(twfLineRefCount(line), 1, "dead-line cancellation leaked a task reference");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "dead normal line published upstream");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "dead normal line published downstream");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "dead-line cancellation reflected Finish");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "dead-line cancellation repeated Finish");
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32(g_twf_buffers.total_recycled,
                       g_twf_buffers.total_acquired,
                       "dead-line cancellation did not settle every buffer exactly once");
    tosRequireNoProcessApiCall();

    twfReleaseObservedLine(line);
    fixtureTeardown(&fixture);
}

static void caseFullRangeDelayArmsExactTimer(void)
{
    twfSetCase("disturber delay uses full [0, INT_MAX] range without 15-bit truncation");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state   = tunnelGetState(fixture.disturber);
    state->chance_payload_delay = 100;
    state->delay_min_ms         = 0;
    state->delay_max_ms         = INT_MAX;

    line_t *line = fixtureNormalLine(&fixture);
    twfRequireEqualU32(fixture.trace.next_init, 1, "upstream Init did not reach next");

    static const uint8_t kDelaySeedKey[32] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba,
                                              0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69,
                                              0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0, 0x01};
    wfrandTestReset(kDelaySeedKey, 0);
    const uint32_t expected_delay = fastRandRange32(0, (uint32_t) INT_MAX);
    twfRequire(expected_delay > 32767U && expected_delay <= (uint32_t) INT_MAX,
               "seeded delay draw did not exceed 15-bit fastRand range");
    wfrandTestReset(kDelaySeedKey, 0);

    tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, UINT8_C(0xA5)));

    twfRequireEqualU32(fixture.trace.next_payload, 0, "delayed payload ran inline");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 1, "delayed payload did not arm exactly one timer");
    twfRequire(fixture.env.loops[0]->timers.root != NULL, "loop timer heap is empty after arming delay");
    const wtimeout_t *armed = (const wtimeout_t *) TIMER_ENTRY(fixture.env.loops[0]->timers.root);
    twfRequireEqualU32(armed->timeout, expected_delay, "armed timer delay did not match full-range RNG draw");

    tunnelCloseFrom(fixture.prev, line);
    twfRequireEqualU32(fixture.trace.next_finish, 1, "upstream Finish did not propagate");
    twfRequireLineStateZeroed(line, fixture.disturber, "Finish did not zero Disturber line state");

    workerMessagesCloseAdmission(&fixture.env.workers[0]);
    workerMessagesCleanupPending(&fixture.env.workers[0]);
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 0, "cancelled delay timer remained armed");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "cancelled delayed payload published after Finish");
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32(
        g_twf_buffers.total_recycled, g_twf_buffers.total_acquired, "delayed payload buffer was not settled once");
    tosRequireNoProcessApiCall();

    twfReleaseObservedLine(line);
    fixtureTeardown(&fixture);
}

static void caseUpstreamFinishSuppressesScheduledDelayedPayload(void)
{
    twfSetCase("disturber upstream packet Finish suppresses a scheduled delayed payload");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state   = tunnelGetState(fixture.disturber);
    state->chance_payload_delay = 100;
    state->delay_min_ms         = 1;
    state->delay_max_ms         = 1;

    line_t *line = fixture.packet_lines[0];
    fixtureReinitializeLineState(&fixture, line);
    const uint32_t recycles_before = twfRecycleCount();

    sbuf_t *payload = fixturePayload(line, UINT8_C(0xA1));
    tunnelNextUpstreamPayload(fixture.prev, line, payload);
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the delayed payload ran inline instead of being scheduled");
    twfRequire(twfLineRefCount(line) > 1, "the scheduled payload did not retain the packet line");
    twfRequireEqualU32(
        twfComponentTimers(fixture.env.loops[0]), 1, "the delayed payload did not arm its owner-worker timer");

    tunnelNextUpstreamFinish(fixture.prev, line);
    twfRequireEqualU32(fixture.trace.next_finish, 1, "upstream packet Finish was not forwarded toward next");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "upstream packet Finish was reflected toward prev");
    twfRequire(! ((disturber_lstate_t *) lineGetState(line, fixture.disturber))->upstream.publication_open,
               "upstream packet Finish did not close the upstream publish direction");
    twfRequire(lineIsAlive(line), "Disturber destroyed the chain-owned packet line on upstream Finish");

    /* Let the real owner-worker timer become due, then drive its callback.
     * The callback must settle the retained buffer rather than publish it after
     * Finish. */
    wwSleepMS(20);
    tosPumpWorker(&fixture.env, 0);

    twfRequireEqualU32(
        fixture.trace.next_payload, 0, "a delayed payload admitted before Finish was forwarded after Finish");
    /* Waking the test event loop also recycles its eventfd read buffer. The
     * ledger proves the exact payload left local ownership without coupling the
     * assertion to that unrelated loop housekeeping. */
    twfRequire(! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, payload),
               "the suppressed delayed payload was not settled");
    twfRequire(twfRecycleCount() > recycles_before, "the scheduled payload did not reach a recycle path");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    fixtureTeardown(&fixture);
}

static void caseDownstreamFinishSettlesHeldPayload(void)
{
    twfSetCase("disturber downstream packet Finish settles a held payload");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state          = tunnelGetState(fixture.disturber);
    state->chance_payload_out_of_order = 100;

    line_t *line = fixture.packet_lines[1];
    fixtureReinitializeLineState(&fixture, line);
    const wid_t    previous_wid    = tosSetCurrentWorker(1);
    const uint32_t recycles_before = twfRecycleCount();

    tunnelPrevDownstreamPayload(fixture.next, line, fixturePayload(line, UINT8_C(0xB2)));
    disturber_lstate_t *ls = lineGetState(line, fixture.disturber);
    twfRequire(ls->downstream.held_payload != NULL, "out-of-order downstream payload was not held");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "the held downstream payload was forwarded early");

    tunnelPrevDownstreamFinish(fixture.next, line);
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "downstream packet Finish was not forwarded toward prev");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "downstream packet Finish was reflected toward next");
    twfRequire(! ls->downstream.publication_open,
               "downstream packet Finish did not close the downstream publish direction");
    twfRequire(ls->downstream.held_payload == NULL, "downstream held payload survived Finish");
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "downstream held payload was not recycled exactly once");
    twfRequire(lineIsAlive(line), "Disturber destroyed the chain-owned packet line on downstream Finish");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    discard tosSetCurrentWorker(previous_wid);
    fixtureTeardown(&fixture);
}

static void caseUpstreamFinishSuppressesQueuedDownstreamReflection(void)
{
    twfSetCase("disturber upstream packet Finish suppresses queued downstream reflection");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state   = tunnelGetState(fixture.disturber);
    state->chance_payload_delay = 100;
    state->delay_min_ms         = 1;
    state->delay_max_ms         = 1;

    line_t *line = fixture.packet_lines[0];
    fixtureReinitializeLineState(&fixture, line);
    sbuf_t *payload = fixturePayload(line, UINT8_C(0xB3));
    tunnelPrevDownstreamPayload(fixture.next, line, payload);
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "the delayed downstream payload ran inline");

    tunnelNextUpstreamFinish(fixture.prev, line);
    disturber_lstate_t *ls = lineGetState(line, fixture.disturber);
    twfRequire(! ls->upstream.publication_open && ! ls->downstream.publication_open,
               "upstream packet Finish did not terminalize both publication directions");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "upstream packet Finish did not propagate toward next");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "upstream packet Finish reflected toward prev");

    wwSleepMS(20);
    tosPumpWorker(&fixture.env, 0);

    twfRequireEqualU32(
        fixture.trace.prev_payload, 0, "queued downstream payload reflected toward the upstream Finish sender");
    twfRequire(! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, payload),
               "the suppressed downstream payload was not settled");
    twfRequire(lineIsAlive(line), "cross-direction suppression destroyed the chain-owned packet line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    fixtureTeardown(&fixture);
}

static void caseDownstreamFinishSuppressesQueuedUpstreamReflection(void)
{
    twfSetCase("disturber downstream packet Finish suppresses queued upstream reflection");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state   = tunnelGetState(fixture.disturber);
    state->chance_payload_delay = 100;
    state->delay_min_ms         = 1;
    state->delay_max_ms         = 1;

    line_t *line = fixture.packet_lines[0];
    fixtureReinitializeLineState(&fixture, line);
    sbuf_t *payload = fixturePayload(line, UINT8_C(0xB4));
    tunnelNextUpstreamPayload(fixture.prev, line, payload);
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the delayed upstream payload ran inline");

    tunnelPrevDownstreamFinish(fixture.next, line);
    disturber_lstate_t *ls = lineGetState(line, fixture.disturber);
    twfRequire(! ls->upstream.publication_open && ! ls->downstream.publication_open,
               "downstream packet Finish did not terminalize both publication directions");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "downstream packet Finish did not propagate toward prev");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "downstream packet Finish reflected toward next");

    wwSleepMS(20);
    tosPumpWorker(&fixture.env, 0);

    twfRequireEqualU32(
        fixture.trace.next_payload, 0, "queued upstream payload reflected toward the downstream Finish sender");
    twfRequire(! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, payload),
               "the suppressed upstream payload was not settled");
    twfRequire(lineIsAlive(line), "cross-direction suppression destroyed the chain-owned packet line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    fixtureTeardown(&fixture);
}

static void caseWorkerStopSettlesPacketStateOnOwnerWorker(void)
{
    twfSetCase("disturber worker Stop settles packet state on worker 1");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state          = tunnelGetState(fixture.disturber);
    state->chance_payload_out_of_order = 100;

    line_t *line = fixture.packet_lines[1];
    fixtureReinitializeLineState(&fixture, line);
    const wid_t    previous_wid    = tosSetCurrentWorker(1);
    const uint32_t recycles_before = twfRecycleCount();

    tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, UINT8_C(0xC3)));
    twfRequire(((disturber_lstate_t *) lineGetState(line, fixture.disturber))->upstream.held_payload != NULL,
               "the owner-worker fixture did not retain an upstream payload");

    disturberTunnelOnWorkerStop(fixture.disturber, 1);

    twfRequireLineStateZeroed(line, fixture.disturber, "worker Stop left Disturber packet state behind");
    twfRequireEqualU32(
        twfRecycleCount() - recycles_before, 1, "worker Stop did not recycle the owner worker's retained packet");
    twfRequire(lineIsAlive(line), "worker Stop destroyed the chain-owned packet line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    /* Idempotence is needed for a partially initialized packet slot. */
    disturberTunnelOnWorkerStop(fixture.disturber, 1);
    twfRequire(lineIsAlive(line), "a repeated worker Stop destroyed the packet line");

    discard tosSetCurrentWorker(previous_wid);
    fixtureTeardown(&fixture);
}

static void caseWorkerStopAllowsFinalizedStreamOnlySlot(void)
{
    twfSetCase("disturber worker Stop tolerates a finalized stream-only packet slot");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureBuildChain(&fixture, false);
    line_t *line = fixtureNormalLine(&fixture);
    tunnelCloseFrom(fixture.prev, line);
    twfReleaseObservedLine(line);
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseClassificationUsesOnlyLocalSlot(void)
{
    twfSetCase("disturber classifies a worker line independently of the other worker's slot");
    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    // Hide the unrelated slot only during this check. Worker 0 must never inspect worker 1's state.
    line_t *other           = fixture.packet_lines[1];
    fixture.packet_lines[1] = NULL;
    twfRequire(disturberIsWorkerPacketLine(fixture.disturber, fixture.packet_lines[0]),
               "the other worker's slot changed local packet identity");
    fixture.packet_lines[1] = other;
    fixtureTeardown(&fixture);
}

static void caseValidNormalLineInPacketChainKeepsNormalFinishRole(void)
{
    twfSetCase("disturber normal line in a packet-containing chain keeps normal Finish role");
    tosResetProcessApi(true);

    disturber_fixture_t fixture;
    fixtureSetup(&fixture);

    disturber_tstate_t *state          = tunnelGetState(fixture.disturber);
    state->chance_payload_out_of_order = 100;
    line_t *normal_line                = fixtureNormalLine(&fixture);
    tunnelNextUpstreamPayload(fixture.prev, normal_line, fixturePayload(normal_line, UINT8_C(0xD1)));

    const uint32_t recycles_before = twfRecycleCount();
    tunnelCloseFrom(fixture.prev, normal_line);

    twfRequireEqualU32(fixture.trace.next_finish, 1, "normal upstream Finish did not propagate toward next");
    twfRequireLineStateZeroed(normal_line, fixture.disturber, "normal Finish retained Disturber line state");
    twfRequireEqualU32(
        twfRecycleCount() - recycles_before, 1, "normal Finish did not recycle its retained payload exactly once");
    twfRequire(! lineIsAlive(normal_line) && lineIsAlive(fixture.packet_lines[0]), "normal close reached packet line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    twfReleaseObservedLine(normal_line);
    fixtureTeardown(&fixture);
}

typedef enum disturber_finalized_geometry_case_e
{
    kDisturberFinalizedGeometryMissingSlots,
    kDisturberFinalizedGeometryMissingPacketSlot,
    kDisturberFinalizedGeometryOutOfRangeWorker,
    kDisturberFinalizedGeometryWrongCurrentWorker,
    kDisturberFinalizedGeometryUnexpectedStreamOnlyPacketSlot,
    kDisturberFinalizedGeometryPacketFinishMissingSlots,
    kDisturberFinalizedGeometryPacketFinishMissingPacketSlot,
    kDisturberFinalizedGeometryPacketFinishWrongSlotOwner,
    kDisturberFinalizedGeometryPacketFinishOnStreamOnlyTopology,
    kDisturberFinalizedGeometryPacketFinishWrongCurrentWorker,
    kDisturberFinalizedGeometryForeignPacketLine,
    kDisturberFinalizedGeometryLineStateDestroyWrongCurrentWorker,
    kDisturberFinalizedGeometryDestroyMissingSlots,
    kDisturberFinalizedGeometryDestroyMissingPacketSlot,
    kDisturberFinalizedGeometryDestroyWrongSlotOwner,
    kDisturberFinalizedGeometryDestroyUnexpectedStreamOnlyPacketSlot,
} disturber_finalized_geometry_case_e;

static void finalizedGeometryAbortBody(void *argument)
{
    const disturber_finalized_geometry_case_e geometry = (disturber_finalized_geometry_case_e) (uintptr_t) argument;

    disturber_fixture_t fixture;
    // Start Destroy probes with drained state so only the injected geometry can reject teardown.
    if (geometry >= kDisturberFinalizedGeometryDestroyMissingSlots)
        fixtureBuildChain(&fixture, true);
    else
        fixtureSetup(&fixture);
    line_t *packet_line_0 = fixture.packet_lines[0];

    switch (geometry)
    {
    case kDisturberFinalizedGeometryMissingSlots:
        fixture.chain->packet_lines = NULL;
        disturberTunnelOnWorkerStop(fixture.disturber, 0);
        break;
    case kDisturberFinalizedGeometryMissingPacketSlot:
        fixture.packet_lines[0] = NULL;
        disturberTunnelOnWorkerStop(fixture.disturber, 0);
        break;
    case kDisturberFinalizedGeometryOutOfRangeWorker:
        disturberTunnelOnWorkerStop(fixture.disturber, kDisturberTestWorkerCount);
        break;
    case kDisturberFinalizedGeometryWrongCurrentWorker:
        discard tosSetCurrentWorker(0);
        disturberTunnelOnWorkerStop(fixture.disturber, 1);
        break;
    case kDisturberFinalizedGeometryUnexpectedStreamOnlyPacketSlot:
        fixture.chain->contains_packet_node = false;
        disturberTunnelOnWorkerStop(fixture.disturber, 0);
        break;
    case kDisturberFinalizedGeometryPacketFinishMissingSlots:
        fixture.chain->packet_lines = NULL;
        disturberTunnelUpstreamFinish(fixture.disturber, packet_line_0);
        break;
    case kDisturberFinalizedGeometryPacketFinishMissingPacketSlot:
        fixture.packet_lines[0] = NULL;
        disturberTunnelUpstreamFinish(fixture.disturber, packet_line_0);
        break;
    case kDisturberFinalizedGeometryPacketFinishWrongSlotOwner:
        fixture.packet_lines[0] = fixture.packet_lines[1];
        disturberTunnelUpstreamFinish(fixture.disturber, packet_line_0);
        break;
    case kDisturberFinalizedGeometryPacketFinishOnStreamOnlyTopology:
        fixture.chain->contains_packet_node = false;
        disturberTunnelUpstreamFinish(fixture.disturber, fixture.packet_lines[0]);
        break;
    case kDisturberFinalizedGeometryPacketFinishWrongCurrentWorker:
        discard tosSetCurrentWorker(0);
        disturberTunnelUpstreamFinish(fixture.disturber, fixture.packet_lines[1]);
        break;
    case kDisturberFinalizedGeometryForeignPacketLine: {
        tunnel_t       *peer  = tunnelCreate(NULL, 0, 0);
        tunnel_chain_t *other = twfChainCreate(&peer, 1, true);
        discard         disturberIsWorkerPacketLine(fixture.disturber, tunnelchainGetWorkerPacketLine(other, 0));
        break;
    }
    case kDisturberFinalizedGeometryLineStateDestroyWrongCurrentWorker:
        discard tosSetCurrentWorker(0);
        disturberLinestateDestroy(fixture.disturber, fixture.packet_lines[1]);
        break;
    case kDisturberFinalizedGeometryDestroyMissingSlots:
        fixture.chain->packet_lines = NULL;
        disturberTunnelDestroy(fixture.disturber, wwLifecycleProcessShutdown());
        break;
    case kDisturberFinalizedGeometryDestroyMissingPacketSlot:
        fixture.packet_lines[0] = NULL;
        disturberTunnelDestroy(fixture.disturber, wwLifecycleProcessShutdown());
        break;
    case kDisturberFinalizedGeometryDestroyWrongSlotOwner:
        fixture.packet_lines[0] = fixture.packet_lines[1];
        disturberTunnelDestroy(fixture.disturber, wwLifecycleProcessShutdown());
        break;
    case kDisturberFinalizedGeometryDestroyUnexpectedStreamOnlyPacketSlot:
        fixture.chain->contains_packet_node = false;
        disturberTunnelDestroy(fixture.disturber, wwLifecycleProcessShutdown());
        break;
    }
}

static void caseFinalizedPacketGeometryAborts(void)
{
    twfSetCase("disturber finalized packet geometry is release-fatal");
    tosResetProcessApi(true);

    tosRequireChildExit("missing finalized packet-line slots",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("a missing finalized packet line",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("an out-of-range finalized packet worker",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryOutOfRangeWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("a foreign worker Stop callback",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryWrongCurrentWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("a stream-only finalized packet slot",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryUnexpectedStreamOnlyPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("runtime packet Finish with missing finalized packet-line slots",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryPacketFinishMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("runtime packet Finish with a missing finalized packet line",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryPacketFinishMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("runtime packet Finish with a mis-owned finalized packet slot",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryPacketFinishWrongSlotOwner,
                        kTosChildDirectAbort);
    tosRequireChildExit("a packet Finish on a stream-only topology",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryPacketFinishOnStreamOnlyTopology,
                        kTosChildDirectAbort);
    tosRequireChildExit("a foreign worker packet Finish callback",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryPacketFinishWrongCurrentWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("a packet line from another chain on the same worker",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryForeignPacketLine,
                        kTosChildDirectAbort);
    tosRequireChildExit("foreign worker packet state destruction",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryLineStateDestroyWrongCurrentWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy missing finalized packet-line slots",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryDestroyMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy missing a finalized packet line",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryDestroyMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy with a mis-owned finalized packet slot",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryDestroyWrongSlotOwner,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy with a stream-only finalized packet slot",
                        finalizedGeometryAbortBody,
                        (void *) (uintptr_t) kDisturberFinalizedGeometryDestroyUnexpectedStreamOnlyPacketSlot,
                        kTosChildDirectAbort);

    tosResetProcessApi(true);
}

static void residualPacketStateDestroyBody(void *argument)
{
    discard argument;

    // Keep worker 0 unused so Destroy must inspect worker 1 to find the residue.
    disturber_fixture_t fixture;
    fixtureBuildChain(&fixture, true);

    disturber_tstate_t *state          = tunnelGetState(fixture.disturber);
    state->chance_payload_out_of_order = 100;

    const wid_t previous_wid = tosSetCurrentWorker(1);
    line_t     *line         = fixture.packet_lines[1];
    tunnelNextUpstreamInit(fixture.prev, line);
    tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, UINT8_C(0xD4)));
    const disturber_lstate_t *ls = lineGetState(line, fixture.disturber);
    twfRequire(ls->upstream.held_payload != NULL, "worker 1 did not retain the out-of-order packet");
    discard tosSetCurrentWorker(previous_wid);

    /* Destroy runs as worker 0 after worker 1 has gone away in production. It
     * must diagnose residue instead of touching worker 1's pool. */
    disturberTunnelDestroy(fixture.disturber, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsUndrainedFinalizedPacketState(void)
{
    twfSetCase("disturber Destroy rejects undrained finalized packet state");
    tosResetProcessApi(true);
    tosRequireChildExit("the undrained packet state", residualPacketStateDestroyBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void activePacketStateDestroyBody(void *argument)
{
    discard             argument;
    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    /* Open publication alone is active state, even without retained bytes. */
    disturberTunnelDestroy(fixture.disturber, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsOpenPacketPublication(void)
{
    twfSetCase("disturber Destroy rejects open packet publication");
    tosResetProcessApi(true);
    tosRequireChildExit("open packet publication", activePacketStateDestroyBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void caseConstructorPreservesUpstreamEst(void)
{
    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t *packet = fixture.packet_lines[0];
    tunnelPrevDownstreamInit(fixture.next, packet);
    tunnelNextUpstreamEst(fixture.prev, packet);
    tunnelNextUpstreamEst(fixture.prev, packet);
    twfRequireEqualU32(fixture.trace.prev_init, 1, "worker packet downstream Init did not reach prev");
    twfRequireEqualU32(fixture.trace.next_est, 2, "production tunnel lost repeated upstream Est");
    fixtureTeardown(&fixture);
}

static input_result_t requireRetainedPayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    const unsigned id = twfTrace(next)->next_payload < 2 ? 1 : 2;
    twfRequire(sbufGetLength(buf) == 1 && sbufReadUI8(buf) == id, "held payload or duplicate lost its bytes or order");
    twfRequire(sbufGetRecalculateChecksum(buf) == (line->is_packet_line && id == 1),
               "retained packet lost its own checksum intent");
    twfRecordNextPayload(next, line, buf);
    return kInputReady;
}

static void caseRetainedPayload(bool packet)
{
    twfSetCase(packet ? "Disturber retained packets" : "Disturber retained UDP datagrams");
    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    disturber_tstate_t *state          = tunnelGetState(fixture.disturber);
    state->chance_payload_out_of_order = 100;
    state->chance_payload_duplication  = 100;
    fixture.next->fnPayloadU           = requireRetainedPayload;
    line_t *line                       = packet ? fixture.packet_lines[0] : fixtureNormalLine(&fixture);
    if (packet)
        fixtureReinitializeLineState(&fixture, line);
    for (unsigned id = 1; id <= 2; ++id)
    {
        sbuf_t *payload = fixturePayload(line, id);
        sbufSetRecalculateChecksum(payload, packet && id == 1);
        tunnelNextUpstreamPayload(fixture.prev, line, payload);
    }
    twfRequireEqualU32(fixture.trace.next_payload, 1, "held payload did not precede deferred input");
    tosPumpWorker(&fixture.env, 0);
    twfRequireEqualU32(fixture.trace.next_payload, 4, "deferred data or duplicate was lost");
    if (! packet)
    {
        tunnelCloseFrom(fixture.prev, line);
        twfReleaseObservedLine(line);
    }
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

static void caseLocalClose(bool instant, bool upstream)
{
    twfSetCase(instant ? "Disturber local close before next Init" : "Disturber local close in Payload");
    disturber_fixture_t fixture;
    fixtureSetup(&fixture);
    disturber_tstate_t *state   = tunnelGetState(fixture.disturber);
    state->chance_instant_close = instant ? 100 : 0;
    state->chance_middle_close  = instant ? 0 : 100;
    line_t *line                = fixtureNormalLine(&fixture);
    if (! instant)
    {
        if (upstream)
            tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line, 1));
        else
            tunnelPrevDownstreamPayload(fixture.next, line, fixturePayload(line, 2));
    }
    twfRequireEqualU32(fixture.trace.next_init, instant ? 0 : 1, "unexpected next Init");
    twfRequireEqualU32(fixture.trace.next_finish, instant ? 0 : 1, "wrong upstream close count");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "owner did not receive exactly one Finish");
    twfRequireNoLeakedBuffers();
    twfReleaseObservedLine(line);

    /* A packet close fault is a directional black hole, not a close. */
    line_t *packet = fixture.packet_lines[0];
    if (upstream)
    {
        tunnelNextUpstreamInit(fixture.prev, packet);
        tunnelNextUpstreamPayload(fixture.prev, packet, fixturePayload(packet, 3));
    }
    else
    {
        tunnelPrevDownstreamInit(fixture.next, packet);
        tunnelPrevDownstreamPayload(fixture.next, packet, fixturePayload(packet, 4));
    }
    twfRequire(lineIsAlive(packet) && fixture.trace.next_payload == 0 && fixture.trace.prev_payload == 0 &&
                   fixture.trace.next_finish == (instant ? 0U : 1U) && fixture.trace.prev_finish == 1,
               "close fault affected packet lifetime or published data");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random provider initialization failed");
    twfRequire(frandGlobalInit(), "fast random global initialization failed");
    frandInit();

    caseConstructorPreservesUpstreamEst();
    for (int direction = 0; direction < 2; ++direction)
    {
        caseLocalClose(true, direction != 0);
        caseLocalClose(false, direction != 0);
    }
    caseRetainedPayload(false);
    caseRetainedPayload(true);
    for (disturber_pending_kind_e pending = kDisturberPendingDelay; pending <= kDisturberPendingReorder; ++pending)
    {
        caseNormalPendingOutput(pending, kDisturberNormalUpstreamFinish);
        caseNormalPendingOutput(pending, kDisturberNormalDownstreamFinish);
        caseNormalPendingOutput(pending, kDisturberNormalNoFinish);
    }
    caseOwnerRetiresBeforeDelayedOutput();
    caseFullRangeDelayArmsExactTimer();
    caseUpstreamFinishSuppressesScheduledDelayedPayload();
    caseDownstreamFinishSettlesHeldPayload();
    caseUpstreamFinishSuppressesQueuedDownstreamReflection();
    caseDownstreamFinishSuppressesQueuedUpstreamReflection();
    caseWorkerStopSettlesPacketStateOnOwnerWorker();
    caseWorkerStopAllowsFinalizedStreamOnlySlot();
    caseClassificationUsesOnlyLocalSlot();
    caseValidNormalLineInPacketChainKeepsNormalFinishRole();
    caseFinalizedPacketGeometryAborts();
    caseDestroyRejectsUndrainedFinalizedPacketState();
    caseDestroyRejectsOpenPacketPublication();

    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("disturber_packet_lifecycle_test: all cases passed");
    return 0;
}
