/*
 * Covers: packetgenerator orderly shutdown; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: caseHealthyWorkerArmsTheTimer, caseDownstreamFinishCancelsPendingTimer,
 * caseReentrantFinishStopsReadyBatch, caseDeadlineTimerFailure,
 * caseDueDeadlineTimerRearmAfterStopRequest, caseRefusedHandoffAborts
 * Checks: Assertion labels include: a healthy wait must arm the deadline timer; the deadline has not
 * arrived, so nothing may be sent; the pending packet must have armed its timer; the worker loop must
 * own the pending timer
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.packetgenerator_orderly_shutdown_test_unit
 */
/*
 * PacketGenerator deadline timer failure injection.
 *
 * The send loop paces itself against a shared monotonic schedule: when the next
 * packet's deadline has not arrived it arms a one-shot timer and returns. If
 * that timer cannot be created the worker can neither pace nor resume, so the
 * failure must request an orderly shutdown and stop the loop. The dangerous
 * regression is a timer failure being read as "the deadline arrived", which
 * would send every remaining packet as fast as the loop can spin.
 */
#include "PacketGenerator/structure.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"

// ---------------------------------------------------------------------------
// wtimerAdd injection
// ---------------------------------------------------------------------------

static bool g_timer_fails                  = false;
static bool g_timer_reset_requests_stop    = false;

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
bool      __real_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool      __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    if (g_timer_fails)
    {
        return NULL;
    }
    return __real_wtimerAdd(loop, cb, timeout_ms, repeat);
}

bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    if (g_timer_reset_requests_stop)
    {
        g_timer_reset_requests_stop = false;
        twfRequire(wloopCloseNormalAdmission(weventGetLoop(timer)), "failed to request stop before timer reset");
    }
    return __real_wtimerReset(timer, timeout_ms);
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

enum
{
    kTestLargeBufferSize = 8192,
    kTestSmallBufferSize = kMaxAllowedPacketLength,
    // Long enough that packet 1's deadline is always still in the future.
    kTestDurationMs = 1000000
};

typedef struct packetgenerator_fixture_s
{
    twf_worker_env_t               env;
    twf_trace_t                    trace;
    tunnel_t                      *sender;
    tunnel_t                      *next;
    tunnel_chain_t                *chain;
    line_t                        *packet_line;
    line_t                        *packet_line_slot[1];
    packetgenerator_worker_state_t worker_slots[1];
    packetgenerator_source_range_t source_ranges[1];
    uint8_t                        packet_bytes[2];
    worker_t                       worker;
} packetgenerator_fixture_t;

static void fixtureSetup(packetgenerator_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, kTestLargeBufferSize, kTestSmallBufferSize, 0);

    fixture->sender = tunnelCreate(NULL, sizeof(packetgenerator_tstate_t), sizeof(packetgenerator_lstate_t));
    twfRequire(fixture->sender != NULL, "failed to create the PacketGenerator tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    tunnelBind(fixture->sender, fixture->next);

    fixture->chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(fixture->chain != NULL, "failed to allocate the test chain");
    fixture->chain->workers_count = 1;
    fixture->sender->chain        = fixture->chain;

    fixture->packet_line         = twfLineCreate(fixture->sender->lstate_size);
    fixture->packet_line_slot[0] = fixture->packet_line;
    fixture->chain->packet_lines = fixture->packet_line_slot;

    packetgenerator_tstate_t *state = tunnelGetState(fixture->sender);
    state->duration_ms              = kTestDurationMs;
    state->total_packets            = 2;
    state->source_ranges            = fixture->source_ranges;
    state->source_range_count       = 1;
    state->source_count             = 1;
    state->packets_per_ip           = 2;
    state->protocol_mode            = kPacketGeneratorProtocolIcmp;
    state->fixed_packet_length      = 1;
    state->bytes_per_source         = sizeof(fixture->packet_bytes);
    state->bytes_per_source_repeat  = 1;
    state->packet_bytes             = fixture->packet_bytes;
    state->workers_count            = 1;
    state->active_workers           = 1;
    state->workers                  = fixture->worker_slots;
    // Same monotonic base packetgeneratorPrepareRuntime publishes, so no time has
    // elapsed against the schedule yet.
    state->schedule_start_ms = getHRTimeUs() / 1000U;

    // This worker owns only packet 1, whose deadline is the full duration away,
    // so the very first loop iteration has to wait rather than send.
    packetgenerator_worker_state_t *slot = &fixture->worker_slots[0];
    slot->tunnel                         = fixture->sender;
    slot->wid                            = 0;
    slot->packet_index_begin             = 1;
    slot->packet_index_end               = 2;
    slot->next_packet_index              = 1;

    fixture->worker.wid  = 0;
    fixture->worker.loop = getWorkerLoop(0);

    fixture->source_ranges[0].base_host = UINT32_C(0xC6336401);
    fixture->source_ranges[0].count     = 1;
}

static void fixtureTeardown(packetgenerator_fixture_t *fixture)
{
    twfLineDestroy(fixture->packet_line);
    memoryFree(fixture->chain);
}

// ---------------------------------------------------------------------------
// The healthy path must still pace itself
// ---------------------------------------------------------------------------

static void caseHealthyWorkerArmsTheTimer(void)
{
    twfSetCase("packetgenerator deadline wait with a working timer");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);

    tosRequireNoProcessApiCall();
    twfRequire(fixture.worker_slots[0].timer != NULL, "a healthy wait must arm the deadline timer");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the deadline has not arrived, so nothing may be sent");

    weventSetUserData(fixture.worker_slots[0].timer, NULL);
    wtimerDelete(fixture.worker_slots[0].timer);
    fixture.worker_slots[0].timer = NULL;

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Downstream Finish must stop a pending timer
// ---------------------------------------------------------------------------

static void caseDownstreamFinishCancelsPendingTimer(void)
{
    twfSetCase("packetgenerator downstream Finish cancels a pending timer");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);

    packetgenerator_worker_state_t *slot = &fixture.worker_slots[0];
    twfRequire(slot->timer != NULL, "the pending packet must have armed its timer");
    twfRequireEqualU32((uint32_t) fixture.env.loop->ntimers, 1, "the worker loop must own the pending timer");

    packetgeneratorTunnelDownStreamFinish(fixture.sender, fixture.packet_line);

    tosRequireNoProcessApiCall();
    twfRequire(slot->stopped, "downstream Finish must stop this worker");
    twfRequire(slot->timer == NULL, "downstream Finish must clear the worker timer slot");
    twfRequireEqualU32((uint32_t) fixture.env.loop->ntimers, 0, "downstream Finish must delete the pending timer");
    twfRequire(lineIsAlive(fixture.packet_line), "PacketGenerator must not destroy the chain-owned packet line");

    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a stopped worker must not restart sending");
    twfRequire(slot->timer == NULL, "a stopped worker must not re-arm its timer");
    twfRequireNoLeakedBuffers();

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// A payload may emit Finish re-entrantly
// ---------------------------------------------------------------------------

static tunnel_t *g_reentrant_finish_sender = NULL;

static void finishSenderDuringPayload(tunnel_t *next, line_t *l, sbuf_t *buf)
{
    twfNextPayload(next, l, buf);
    packetgeneratorTunnelDownStreamFinish(g_reentrant_finish_sender, l);
}

static void caseReentrantFinishStopsReadyBatch(void)
{
    twfSetCase("packetgenerator re-entrant downstream Finish stops a ready batch");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    packetgenerator_tstate_t       *state = tunnelGetState(fixture.sender);
    packetgenerator_worker_state_t *slot  = &fixture.worker_slots[0];

    const uint64_t now_ms    = getHRTimeUs() / 1000U;
    state->duration_ms       = 1;
    state->schedule_start_ms = (now_ms > 2U) ? (now_ms - 2U) : 0;
    slot->packet_index_begin = 0;
    slot->packet_index_end   = 2;
    slot->next_packet_index  = 0;

    g_reentrant_finish_sender = fixture.sender;
    fixture.next->fnPayloadU  = finishSenderDuringPayload;

    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);

    g_reentrant_finish_sender = NULL;

    tosRequireNoProcessApiCall();
    twfRequireEqualU32(fixture.trace.next_payload, 1, "no payload may follow the re-entrant Finish");
    twfRequire(slot->stopped, "the re-entrant Finish must stop this worker");
    twfRequireEqualU32(
        (uint32_t) slot->next_packet_index, 1, "the payload accepted before Finish must be counted exactly once");
    twfRequire(slot->timer == NULL, "the stopped worker must not retain or arm a timer");
    twfRequire(lineIsAlive(fixture.packet_line), "PacketGenerator must leave the worker packet line alive");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&state->completed_workers),
                       0,
                       "a stopped worker must not be reported as fully transmitted");
    twfRequireNoLeakedBuffers();

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: the deadline timer cannot be created
// ---------------------------------------------------------------------------

static void caseDeadlineTimerFailure(void)
{
    twfSetCase("packetgenerator deadline timer failure");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    const uint32_t recycles_before = twfRecycleCount();

    g_timer_fails = true;
    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);
    g_timer_fails = false;

    tosRequireAcceptedRequest(1);

    // A timer failure must never be read as "the deadline arrived": the queued
    // packet stays queued and the worker never reports itself finished.
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a timer failure must not send the pending packet");
    twfRequireEqualU32(
        (uint32_t) fixture.worker_slots[0].next_packet_index, 1, "a timer failure must not advance next_packet_index");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&((packetgenerator_tstate_t *) tunnelGetState(fixture.sender))->completed_workers),
        0,
        "a timer failure must not mark the worker complete");
    twfRequire(fixture.worker_slots[0].timer == NULL, "the failed timer slot must stay NULL");
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 0, "no packet buffer may be allocated after the failure");
    twfRequireNoLeakedBuffers();

    fixtureTeardown(&fixture);
}

static void caseDueDeadlineTimerRearmAfterStopRequest(void)
{
    twfSetCase("packetgenerator final admitted timer callback rearms after a stop request");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);
    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);

    packetgenerator_worker_state_t *slot  = &fixture.worker_slots[0];
    wtimer_t                       *timer = slot->timer;
    twfRequire(timer != NULL, "the pending packet must have armed its timer");
    const uint32_t timers_before = fixture.env.loop->ntimers;
    timer->next_timeout          = 0;

    g_timer_reset_requests_stop = true;
    discard wloopProcessEvents(fixture.env.loop, 0);

    tosRequireNoProcessApiCall();
    twfRequire(! wloopIsQuiescing(fixture.env.loop), "a stop request closed admission inside the callback");
    twfRequire(slot->timer == timer, "the admitted callback failed to retain its rearmed timer");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "rearming before the deadline must not send the pending packet");
    twfRequireEqualU32((uint32_t) fixture.env.loop->ntimers, timers_before, "the admitted reset lost its timer");

    wloopBeginQuiesce(fixture.env.loop);
    packetgeneratorStopWorker(slot);
    twfRequire(slot->timer == NULL, "worker Stop retained the rearmed timer slot");
    twfRequireEqualU32(
        (uint32_t) fixture.env.loop->ntimers, timers_before - 1U, "worker Stop did not reclaim the timer exactly once");
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: the worker-0 handoff is refused
// ---------------------------------------------------------------------------

static void refusedHandoffBody(void *argument)
{
    discard argument;

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    g_timer_fails = true;
    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);
}

static void caseRefusedHandoffAborts(void)
{
    twfSetCase("packetgenerator deadline timer failure with a refused handoff");

    tosResetProcessApi(false);
    tosRequireChildExit("the refused-handoff timer failure", refusedHandoffBody, NULL, kTosChildFallbackAbort);

    tosResetProcessApi(true);
}

int main(void)
{
    if (getenv("WATERWALL_TSAN_POSITIVE_ONLY") != NULL)
    {
        caseDueDeadlineTimerRearmAfterStopRequest();
        puts("packetgenerator_orderly_shutdown_test: TSAN-positive case passed");
        return 0;
    }

    caseHealthyWorkerArmsTheTimer();
    caseDownstreamFinishCancelsPendingTimer();
    caseReentrantFinishStopsReadyBatch();
    caseDeadlineTimerFailure();
    caseDueDeadlineTimerRearmAfterStopRequest();
    caseRefusedHandoffAborts();

    printf("packetgenerator_orderly_shutdown_test: all cases passed\n");
    return 0;
}
