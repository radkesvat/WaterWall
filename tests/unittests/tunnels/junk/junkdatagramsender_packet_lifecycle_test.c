/*
 * Covers: JunkDatagramSender packet and borrowed normal-line publication lifetime.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: packet Finish, normal-line Finish in both directions, nested receiver close with/without
 * delayed copies, active publication, owner death before delayed execution, constructor Est forwarding.
 * Checks: No publication after local Finish, exact buffer/reference settlement, zeroed normal state,
 * directional Finish propagation and chain-owned packet survival.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.junkdatagramsender_packet_lifecycle_unit
 */
/* A live line does not authorize output after this node's state is destroyed. */

#include "JunkDatagramSender/structure.h"

#include "fixtures/dispatch_timers.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"

enum
{
    kJunkTestLargeBuffer = 8192,
    kJunkTestSmallBuffer = 1024,
};

typedef struct junk_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *junk;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    node_t           node;
    line_t          *line;
    bool             packet_role;
} junk_fixture_t;

static junk_fixture_t *g_fixture;

/* Duplication allocates through getters in buffer_pool.c itself, which GNU
 * --wrap cannot intercept from within that same translation unit. Keep those
 * scheduled copies in the existing acquisition/settlement ledger too. */
sbuf_t *__real_sbufDuplicateByPool(buffer_pool_t *pool, const sbuf_t *buf);
sbuf_t *__wrap_sbufDuplicateByPool(buffer_pool_t *pool, const sbuf_t *buf);

sbuf_t *__wrap_sbufDuplicateByPool(buffer_pool_t *pool, const sbuf_t *buf)
{
    return twfTrackAcquired(__real_sbufDuplicateByPool(pool, buf));
}

static void fixtureCreate(junk_fixture_t *fixture, bool packet_role, cJSON *settings)
{
    memoryZero(fixture, sizeof(*fixture));
    tosWorkerEnvSetup(&fixture->env, 1, kJunkTestLargeBuffer, kJunkTestSmallBuffer);
    fixture->node = (node_t) {.type                  = (char *) "JunkDatagramSender",
                              .layer_group_prev_node = kNodeLayerSameAsNext,
                              .layer_group_next_node = kNodeLayerSameAsPrev,
                              .node_settings_json    = settings};
    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->junk = junkdatagramsenderTunnelCreate(&fixture->node);
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->junk != NULL, "failed to create the JunkDatagramSender fixture tunnel");
    tunnelBind(fixture->prev, fixture->junk);
    tunnelBind(fixture->junk, fixture->next);
    tunnel_t *path[]     = {fixture->prev, fixture->junk, fixture->next};
    fixture->chain       = twfChainCreate(path, ARRAY_SIZE(path), packet_role);
    fixture->packet_role = packet_role;
    g_fixture            = fixture;
}

static void fixtureSetup(junk_fixture_t *fixture, bool packet_role)
{
    fixtureCreate(fixture, packet_role, NULL);
    fixture->line = packet_role ? tunnelchainGetWorkerPacketLine(fixture->chain, 0) : twfObservedLine(fixture->prev);
    if (! packet_role)
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(fixture->line), kAddressContextTransportBoth);
    twfRequire(junkdatagramsenderIsWorkerPacketLine(fixture->junk, fixture->line) == packet_role,
               "fixture line role does not match the chain's packet slot");

    junkdatagramsender_tstate_t *ts = tunnelGetState(fixture->junk);
    ts->selected_protocol_mask      = UINT64_C(1) << kJunkDatagramSenderProtocolDns;
    ts->keep_sending_max_ms         = 1;

    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(fixture->line)) ==
                   (packet_role ? kAddressContextTransportNone : kAddressContextTransportUdp),
               "JunkDatagramSender selected the wrong normal-line transport or modified a packet line");
}

static void fixtureTeardown(junk_fixture_t *fixture)
{
    junkdatagramsenderTunnelOnWorkerStop(fixture->junk, 0);
    if (fixture->line != NULL)
    {
        twfRequireLineStateZeroed(fixture->line, fixture->junk, "fixture cleanup found nonzero line state");
        twfRequireEqualU32(twfLineRefCount(fixture->line), 1, "fixture cleanup found an unsettled task reference");
        if (fixture->packet_role)
            twfRequire(lineIsAlive(fixture->line), "worker stop closed the packet line");
        else
            twfReleaseObservedLine(fixture->line);
    }
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    tunnelDestroy(fixture->junk);
    tunnelDestroy(fixture->prev);
    tosWorkerEnvTeardown(&fixture->env);
    g_fixture = NULL;
}

static sbuf_t *fixturePayload(line_t *line)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = UINT8_C(0xA5);
    return buf;
}

static input_result_t finishFromFirstJunk(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t         *buf     = inputTake(input);
    junk_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL && next == fixture->next, "re-entrant JunkDatagramSender callback lost its fixture");
    twfRecordNextPayload(next, line, buf);
    if (fixture->trace.next_payload == 1)
    {
        /* A packet source may forward another upstream event in this
         * traversal. A normal recipient closes its own slot. Its reverse
         * Finish must wait for the caller's admitted batch to unwind. */
        if (fixture->packet_role)
            tunnelNextUpstreamFinish(fixture->prev, line);
        else
        {
            tunnelCloseFrom(next, line);
            twfRequire(lineTunnelIsAttached(line, fixture->junk) && ! lineTunnelIsAttached(line, next) &&
                           fixture->trace.prev_finish == 0,
                       "nested normal close retired the outer callback");
        }
    }
    return kInputReady;
}

static void caseReentrantPacketFinishStopsImmediateProgress(void)
{
    twfSetCase("JunkDatagramSender re-entrant packet Finish stops immediate progress");
    tosResetProcessApi(true);

    junk_fixture_t fixture;
    fixtureSetup(&fixture, true);
    fixture.next->fnPayloadU = finishFromFirstJunk;

    junkdatagramsender_tstate_t *ts = tunnelGetState(fixture.junk);
    ts->keep_sending_max_ms         = 0;

    const wid_t previous_wid = tosSetCurrentWorker(0);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fixturePayload(fixture.line));

    twfRequireEqualU32(fixture.trace.next_payload, 1, "payload progress continued after re-entrant packet Finish");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "re-entrant packet Finish did not propagate toward next");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "re-entrant packet Finish reflected toward its sender");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 0, "re-entrant case unexpectedly armed a timer");
    twfRequire(lineIsAlive(fixture.line), "re-entrant Finish destroyed the packet line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    discard tosSetCurrentWorker(previous_wid);
    fixtureTeardown(&fixture);
}

static void casePacketFinishSuppressesDelayedJunk(void)
{
    twfSetCase("JunkDatagramSender packet Finish suppresses delayed junk");
    tosResetProcessApi(true);

    junk_fixture_t fixture;
    fixtureSetup(&fixture, true);

    const wid_t previous_wid = tosSetCurrentWorker(0);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fixturePayload(fixture.line));

    twfRequireEqualU32(
        fixture.trace.next_payload, 2, "the immediate junk and original packet were not both published before Finish");
    twfRequireEqualU32(
        twfComponentTimers(fixture.env.loops[0]), 1, "the delayed junk copy did not arm its owner-worker timer");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 2, "the delayed junk copy did not retain the packet line");

    tunnelPrevDownstreamFinish(fixture.next, fixture.line);
    junkdatagramsender_lstate_t *ls = lineGetState(fixture.line, fixture.junk);
    twfRequire(! ls->publication_open, "packet Finish left delayed publication open");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "downstream packet Finish did not propagate toward prev");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "downstream packet Finish reflected toward next");
    twfRequire(lineIsAlive(fixture.line), "JunkDatagramSender destroyed the chain-owned packet line");

    wwSleepMS(20);
    tosPumpWorker(&fixture.env, 0);

    twfRequireEqualU32(fixture.trace.next_payload, 2, "delayed junk was published after packet-line Finish");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "delayed junk retained its task reference after settlement");
    twfRequire(lineIsAlive(fixture.line), "delayed settlement destroyed the packet line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    discard tosSetCurrentWorker(previous_wid);
    fixtureTeardown(&fixture);
}

static void fixtureFinish(junk_fixture_t *fixture, bool upstream)
{
    if (upstream)
    {
        tunnelCloseFrom(fixture->prev, fixture->line);
    }
    else
    {
        tunnelCloseFrom(fixture->next, fixture->line);
    }
    twfRequireEqualU32(fixture->trace.next_finish, upstream ? 1 : 0, "Finish propagation toward next was incorrect");
    twfRequireEqualU32(fixture->trace.prev_finish, upstream ? 0 : 1, "Finish propagation toward prev was incorrect");
    twfRequire(! lineIsAlive(fixture->line), "the last normal participant failed to retire");
    twfRequireLineStateZeroed(fixture->line, fixture->junk, "normal Finish did not zero the aligned local state");
}

/* The normal application path generates upstream. Exercise the common
 * downstream helper within a real admitted frame, with its own direction. */
static void submitDownstreamBatch(tunnel_t *self, line_t *line)
{
    twfRequire(junkdatagramsenderSendJunk(self, line, kJunkDatagramSenderDirectionDownstream),
               "active downstream junk generation was interrupted");
}

static void fixtureQueueBothDirections(junk_fixture_t *fixture)
{
    tunnelNextUpstreamPayload(fixture->prev, fixture->line, fixturePayload(fixture->line));
    fixture->junk->fnEstD = submitDownstreamBatch;
    tunnelPrevDownstreamEst(fixture->next, fixture->line);

    twfRequireEqualU32(fixture->trace.next_payload, 2, "upstream junk and application payload did not publish");
    twfRequireEqualU32(fixture->trace.prev_payload, 1, "downstream immediate junk did not publish");
    twfRequireEqualU32(twfComponentTimers(fixture->env.loops[0]), 2, "both delayed directions were not armed");
    twfRequireEqualU32(twfLineRefCount(fixture->line), 4, "each delayed direction must hold exactly one reference");
    twfRequireEqualU32(g_twf_buffers.live_count, 2, "each delayed direction must retain exactly one buffer");
    twfRequireEqualU32(g_twf_buffers.total_acquired, 5, "unexpected active junk buffer acquisitions");
    twfRequireEqualU32(twfRecycleCount(), 3, "immediate output buffers did not settle exactly once");
}

static void fixturePumpDelayed(junk_fixture_t *fixture)
{
    wwSleepMS(20);
    tosPumpWorker(&fixture->env, 0);
    twfRequireEqualU32(twfComponentTimers(fixture->env.loops[0]), 0, "delayed copies left their timers armed");
}

static void caseNormalFinishSuppressesDelayedJunk(bool upstream)
{
    twfSetCase(upstream ? "JunkDatagramSender upstream normal Finish suppresses both delayed directions"
                        : "JunkDatagramSender downstream normal Finish suppresses both delayed directions");
    tosResetProcessApi(true);

    junk_fixture_t fixture;
    fixtureSetup(&fixture, false);
    fixtureQueueBothDirections(&fixture);
    fixtureFinish(&fixture, upstream);

    twfRequireEqualU32(twfLineRefCount(fixture.line), 3, "Finish prematurely settled scheduler-owned references");
    twfRequireEqualU32(g_twf_buffers.live_count, 2, "Finish prematurely settled scheduler-owned copies");
    fixturePumpDelayed(&fixture);

    twfRequireEqualU32(fixture.trace.next_payload, 2, "upstream delayed junk published after normal Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "downstream delayed junk published after normal Finish");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "normal delayed tasks did not return their references");
    twfRequireEqualU32(twfRecycleCount(), 5, "normal delayed buffers did not settle exactly once");
    twfRequire(g_twf_buffers.last_recycle_pool == lineGetBufferPool(fixture.line),
               "normal delayed copy was not recycled through its line's pool");

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fixturePayload(fixture.line));
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, fixturePayload(fixture.line));
    twfRequireEqualU32(fixture.trace.next_payload, 2, "upstream input published after normal Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "downstream input published after normal Finish");
    twfRequireEqualU32(fixture.trace.next_finish, upstream ? 1 : 0, "late work added or reflected upstream Finish");
    twfRequireEqualU32(fixture.trace.prev_finish, upstream ? 0 : 1, "late work added or reflected downstream Finish");
    twfRequireEqualU32(twfRecycleCount(), 7, "closed publication did not settle both incoming buffers");
    twfRequireLineStateZeroed(fixture.line, fixture.junk, "late work modified destroyed normal state");
    twfRequire(! lineIsAlive(fixture.line), "delayed settlement revived the normal line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseReceiverCloseDuringBatch(bool delayed)
{
    twfSetCase(delayed ? "JunkDatagramSender receiver close during batch and delayed copy"
                       : "JunkDatagramSender receiver close during batch without delays");
    tosResetProcessApi(true);

    junk_fixture_t fixture;
    fixtureSetup(&fixture, false);
    fixture.next->fnPayloadU        = finishFromFirstJunk;
    junkdatagramsender_tstate_t *ts = tunnelGetState(fixture.junk);
    ts->packet_count_min = ts->packet_count_max = 3;
    ts->keep_sending_max_ms                     = delayed ? 1 : 0;

    const uint32_t baseline = twfLineRefCount(fixture.line);
    sbuf_t        *original = fixturePayload(fixture.line);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, original);

    twfRequireEqualU32(
        fixture.trace.next_payload, 1, "junk batch or original payload continued after nested normal Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "nested normal Finish reflected a payload downstream");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "nested normal Finish did not propagate toward prev");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "nested normal Finish reflected toward its sender");
    twfRequireLineStateZeroed(fixture.line, fixture.junk, "nested normal Finish did not zero the local state");
    twfRequire(! lineIsAlive(fixture.line), "nested receiver close left the normal line attached");
    twfRequireLastRecycle(
        original, lineGetBufferPool(fixture.line), "interrupted batch did not recycle its original buffer");
    /* The receiver retired after the first packet. The outer batch still
     * owns its three immediate copies and the application buffer, and the
     * dispatcher must discard every later handoff to that receiver. */
    const uint32_t copies = delayed ? 3 : 0;
    twfRequireEqualU32(g_twf_buffers.total_acquired, 4 + copies, "unexpected batch size");
    twfRequireEqualU32(twfRecycleCount(), 4, "immediate batch and application buffer did not settle once");
    twfRequireEqualU32(twfLineRefCount(fixture.line), baseline - 1 + copies, "incorrect task reference count");
    twfRequireEqualU32(g_twf_buffers.live_count, copies, "unexpected pending duplicate count");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), copies, "unexpected pending timer count");
    if (delayed)
    {
        fixturePumpDelayed(&fixture);
        twfRequireEqualU32(fixture.trace.next_payload, 1, "nested normal Finish allowed delayed publication");
        twfRequireEqualU32(twfRecycleCount(), 4 + copies, "delayed copies did not settle exactly once");
    }
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "tasks retained the normal line");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "nested late work added downstream Finish");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "nested late work reflected upstream Finish");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseNormalActivePublication(void)
{
    twfSetCase("JunkDatagramSender Init opens ordinary and delayed normal-line publication");
    tosResetProcessApi(true);

    junk_fixture_t fixture;
    fixtureSetup(&fixture, false);
    twfRequireEqualU32(fixture.trace.next_init, 1, "Init did not reach the recording next neighbour");
    fixtureQueueBothDirections(&fixture);
    fixturePumpDelayed(&fixture);

    twfRequireEqualU32(fixture.trace.next_payload, 3, "active upstream delayed junk did not publish");
    twfRequireEqualU32(fixture.trace.prev_payload, 2, "active downstream delayed junk did not publish");
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, fixturePayload(fixture.line));
    twfRequireEqualU32(fixture.trace.prev_payload, 3, "active downstream application payload did not publish");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 2, "active delayed tasks retained their line references");
    twfRequireEqualU32(g_twf_buffers.total_acquired, 6, "active output acquired unexpected buffers");
    twfRequireEqualU32(twfRecycleCount(), 6, "active output buffers did not settle exactly once");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    fixtureFinish(&fixture, true);
    fixtureTeardown(&fixture);
}

static void caseOwnerDestroysBeforeDelayedJunk(void)
{
    twfSetCase("JunkDatagramSender owner destroys normal line before delayed execution");
    tosResetProcessApi(true);

    junk_fixture_t fixture;
    fixtureSetup(&fixture, false);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fixturePayload(fixture.line));
    twfRequireEqualU32(twfLineRefCount(fixture.line), 3, "delayed copy did not retain the normal line");

    fixtureFinish(&fixture, false);
    twfRequire(! lineIsAlive(fixture.line), "normal-line owner did not close its line");
    fixturePumpDelayed(&fixture);

    twfRequireEqualU32(fixture.trace.next_payload, 2, "scheduler published junk on a dead normal line");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "scheduler cancellation retained its normal-line reference");
    twfRequireEqualU32(g_twf_buffers.total_acquired, 3, "unexpected owner-death buffer acquisitions");
    twfRequireEqualU32(twfRecycleCount(), 3, "owner-death cancellation did not settle every buffer once");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseConstructorPreservesUpstreamEst(void)
{
    junk_fixture_t fixture;
    fixtureSetup(&fixture, true);
    tunnelPrevDownstreamInit(fixture.next, fixture.line);
    tunnelNextUpstreamEst(fixture.prev, fixture.line);
    tunnelNextUpstreamEst(fixture.prev, fixture.line);
    twfRequireEqualU32(fixture.trace.prev_init, 1, "missing downstream packet Init");
    twfRequireEqualU32(fixture.trace.next_est, 2, "production tunnel lost upstream Est forwarding");
    fixtureTeardown(&fixture);
}

static void caseDisabledTriggerPreservesOffer(void)
{
    twfSetCase("JunkDatagramSender with zero triggers preserves streams and flexible offers");
    junk_fixture_t fixture;
    cJSON *settings = cJSON_CreateObject();
    cJSON_AddNumberToObject(settings, "resend-again-times", 0);
    fixtureCreate(&fixture, false, settings);
    twfRequire(fixture.node.layer_group_prev_node == kNodeLayerSameAsNext &&
                   fixture.node.layer_group_next_node == kNodeLayerSameAsPrev,
               "disabled generation restricted the configured links to datagrams");
    const uint8_t offers[] = {kAddressContextTransportTcp, kAddressContextTransportBoth};
    for (size_t i = 0; i < ARRAY_SIZE(offers); ++i)
    {
        line_t *line = twfObservedLine(fixture.prev);
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), offers[i]);
        const uint32_t initial_inits    = fixture.trace.next_init;
        const uint32_t initial_payloads = fixture.trace.next_payload;
        tunnelNextUpstreamInit(fixture.prev, line);
        twfRequire(fixture.trace.next_init == initial_inits + 1 &&
                       addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) == offers[i],
                   "zero triggers refused or narrowed the live offer");
        tunnelNextUpstreamPayload(fixture.prev, line, fixturePayload(line));
        twfRequireEqualU32(fixture.trace.next_payload, initial_payloads + 1, "disabled node emitted junk");
        tunnelCloseFrom(fixture.prev, line);
        twfReleaseObservedLine(line);
    }
    fixtureTeardown(&fixture);
    cJSON_Delete(settings);
}

static void caseRejectStream(void)
{
    twfSetCase("JunkDatagramSender rejects a stream without opening a branch");
    junk_fixture_t fixture;
    fixtureCreate(&fixture, true, NULL);
    line_t *line = twfObservedLine(fixture.prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(fixture.prev, line);
    twfRequireEqualU32(fixture.trace.next_init, 0, "stream refusal opened a branch");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "stream refusal closed an unopened branch");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "stream refusal did not close the owner");
    twfReleaseObservedLine(line);
    fixtureTeardown(&fixture);
}

static void cleanupWithoutWorker(void *argument)
{
    junk_fixture_t fixture;
    fixtureSetup(&fixture, true);
    testWorkerUnbindWID();
    if (argument)
        discard junkdatagramsenderFinishPacketLine(fixture.junk, fixture.line);
    else
        junkdatagramsenderTunnelOnWorkerStop(fixture.junk, 0);
}

static void casePacketCleanupRequiresOwner(void)
{
    twfSetCase("JunkDatagramSender rejects packet cleanup outside the owner worker");
    tosResetProcessApi(true);
    bool finish = true;
    tosRequireChildExit("an unregistered packet worker Stop", cleanupWithoutWorker, NULL, kTosChildDirectAbort);
    tosRequireChildExit("an unregistered packet Finish", cleanupWithoutWorker, &finish, kTosChildDirectAbort);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random provider initialization failed");
    twfRequire(frandGlobalInit(), "fast random global initialization failed");
    frandInit();

    caseConstructorPreservesUpstreamEst();
    caseRejectStream();
    caseDisabledTriggerPreservesOffer();
    caseReentrantPacketFinishStopsImmediateProgress();
    casePacketFinishSuppressesDelayedJunk();
    caseNormalActivePublication();
    caseReceiverCloseDuringBatch(false);
    caseReceiverCloseDuringBatch(true);
    caseNormalFinishSuppressesDelayedJunk(true);
    caseNormalFinishSuppressesDelayedJunk(false);
    caseOwnerDestroysBeforeDelayedJunk();
    casePacketCleanupRequiresOwner();

    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("junkdatagramsender_packet_lifecycle_test: all cases passed");
    return 0;
}
