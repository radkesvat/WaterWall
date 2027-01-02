/*
 * Covers: packetgenerator orderly shutdown; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseHealthyWorkerArmsTheTimer, caseDownstreamFinishCancelsPendingTimer,
 * caseReentrantFinishStopsReadyBatch, casePauseAndResume, caseDeadlineTimerFailure,
 * caseDueDeadlineTimerRearmAfterStopRequest, caseRefusedHandoffAborts
 * CTest: waterwall.packetgenerator_orderly_shutdown_test_unit
 */
/*
 * PacketGenerator deadline timer failure injection.
 *
 * The worker waits for the next packet's deadline on a one-shot timer.
 * If creation or reset fails, the worker must stop and request an orderly
 * shutdown. The waiting packet stays queued.
 */
#include "PacketGenerator/structure.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_dispatch.h"

// ---------------------------------------------------------------------------
// Deadline timer injection
// ---------------------------------------------------------------------------

static bool g_timer_add_fails           = false;
static bool g_timer_reset_fails         = false;
static bool g_timer_reset_requests_stop = false;

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
bool      __real_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool      __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    if (g_timer_add_fails)
    {
        return NULL;
    }
    return __real_wtimerAdd(loop, cb, timeout_ms, repeat);
}

bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    if (g_timer_reset_fails)
    {
        g_timer_reset_fails = false;
        return false;
    }
    if (g_timer_reset_requests_stop)
    {
        g_timer_reset_requests_stop = false;
        twfRequire(wloopRequestQuiesce(weventGetLoop(timer)), "failed to request stop before timer reset");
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
    packetgenerator_worker_state_t *worker_slots;
    worker_t                       worker;
} packetgenerator_fixture_t;

static void fixtureSetup(packetgenerator_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, kTestLargeBufferSize, kTestSmallBufferSize, 0);

    fixture->sender = tunnelCreate(NULL, sizeof(packetgenerator_tstate_t), 0);
    twfRequire(fixture->sender != NULL, "failed to create the PacketGenerator tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    tunnelBind(fixture->sender, fixture->next);

    fixture->sender->fnEstD          = packetgeneratorTunnelDownstreamEst;
    fixture->sender->fnPacketPauseD  = packetgeneratorTunnelDownstreamPause;
    fixture->sender->fnPacketResumeD = packetgeneratorTunnelDownstreamResume;
    fixture->sender->fnFinishD       = packetgeneratorTunnelDownstreamFinish;
    tunnel_t *path[]                 = {fixture->sender, fixture->next};
    fixture->chain                   = twfChainCreate(path, ARRAY_SIZE(path), true);
    fixture->packet_line             = tunnelchainGetWorkerPacketLine(fixture->chain, 0);
    tunnelNextUpstreamInit(fixture->sender, fixture->packet_line);

    packetgenerator_tstate_t *state = tunnelGetState(fixture->sender);
    state->duration_ms              = kTestDurationMs;
    state->source_ranges            = memoryAllocateZero(sizeof(*state->source_ranges));
    state->source_ranges[0]         = (packetgenerator_source_range_t) {.base_host = UINT32_C(0xC6336401), .count = 2};
    state->source_range_count       = 1;
    state->source_count             = 2;
    state->packets_per_ip           = 1;
    state->protocol_mode            = kPacketGeneratorProtocolUdp;
    state->src_port                 = 40123;
    state->dest_port                = 40234;
    state->dest_addr_host           = UINT32_C(0xC0000201);
    state->dest_addr_network        = lwip_htonl(state->dest_addr_host);
    packetgeneratorPrepareRuntime(fixture->sender);
    twfRequire(state->total_packets == 2 && state->workers != NULL, "failed to prepare two source packets");
    fixture->worker_slots    = state->workers;
    state->schedule_start_ms = getHRTimeUs() / 1000U;

    // This worker owns only packet 1, whose deadline is the full duration away,
    // so the very first loop iteration has to wait rather than send.
    packetgenerator_worker_state_t *slot = &fixture->worker_slots[0];
    slot->packet_index_begin             = 1;
    slot->next_packet_index              = 1;

    fixture->worker.wid  = 0;
    fixture->worker.loop = getWorkerLoop(0);
}

static void setElapsedSchedule(packetgenerator_tstate_t *state)
{
    // Both packets must be due before feedback arrives, even on a freshly booted runner.
    const uint64_t now_ms    = getHRTimeUs() / 1000U;
    state->duration_ms       = 1;
    state->schedule_start_ms = (now_ms > 2U) ? (now_ms - 2U) : 0;
}

static void fixtureTeardown(packetgenerator_fixture_t *fixture)
{
    packetgeneratorTunnelOnWorkerQuiesce(fixture->sender, 0);
    twfRequire(! lineRunnableEventCount(fixture->packet_line), "packet dispatcher retained work");
    twfRequire(lineIsAlive(fixture->packet_line), "worker released its packet line");
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    packetgeneratorTunnelDestroy(fixture->sender, wwLifecycleProcessShutdown());
    twfWorkerEnvTeardown(&fixture->env);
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

    tunnelPrevDownstreamFinish(fixture.next, fixture.packet_line);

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

static unsigned g_feedback_count;

static input_result_t finishSenderDuringPayload(tunnel_t *next, line_t *l, input_t *input)
{
    twfRequireEqualU32(twfLineRefCount(l), 1, "PacketGenerator retained the line during synchronous delivery");
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(next, l, buf);
    for (unsigned i = 0; i < g_feedback_count; ++i)
        tunnelPrevDownstreamEst(next, l);
    tunnelPrevDownstreamFinish(next, l);
    return kInputReady;
}

static void caseReentrantFinishStopsReadyBatch(unsigned feedback, bool final_packet)
{
    twfSetCase("packetgenerator re-entrant downstream Finish stops a ready batch");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    packetgenerator_tstate_t       *state = tunnelGetState(fixture.sender);
    packetgenerator_worker_state_t *slot  = &fixture.worker_slots[0];

    setElapsedSchedule(state);
    slot->packet_index_begin = 0;
    slot->packet_index_end   = 2;
    slot->next_packet_index  = 0;

    if (final_packet)
        slot->packet_index_end = 1;
    g_feedback_count         = feedback;
    fixture.next->fnPayloadU = finishSenderDuringPayload;

    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);

    twfRequireEqualU32(fixture.trace.next_payload, 1, "producer overtook earlier feedback");
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_workers), 0, "producer completed before delayed Finish");
    if (feedback >= kTunnelDispatchQuantum)
    {
        twfRequire(! slot->stopped && lineRunnableEventCount(fixture.packet_line) != 0,
                   "Finish did not span a dispatch turn");
        discard wloopProcessEvents(fixture.env.loop, 0);
    }
    g_feedback_count = 0;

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

static input_result_t pauseFromFirstPacket(tunnel_t *next, line_t *packet, input_t *input)
{
    sbuf_t        *buf   = inputTake(input);
    const uint8_t *bytes = sbufGetRawPtr(buf);
    twfRequire(sbufGetLength(buf) == kPacketGeneratorUdpPacketLength && bytes[9] == IP_PROTO_UDP &&
                   GET_BE32(bytes + 12) == UINT32_C(0xC6336401) + twfTrace(next)->next_payload &&
                   GET_BE32(bytes + 16) == UINT32_C(0xC0000201) && GET_BE16(bytes + 20) == 40123 &&
                   GET_BE16(bytes + 22) == 40234,
               "generated datagram lost its endpoints or arrived out of order");
    twfRequire(lineGetSourceAddressContext(packet)->port == 0 && lineGetDestinationAddressContext(packet)->port == 0,
               "generator copied packet ports onto the shared worker line");
    twfRecordNextPayload(next, packet, buf);
    if (twfTrace(next)->next_payload == 1)
    {
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(next, packet);
        tunnelPacketPrevDownstreamPause(next, packet);
        tunnelPacketPrevDownstreamPause(next, packet);
    }
    return kInputReady;
}

static void casePauseAndResume(bool stop)
{
    twfSetCase("PacketGenerator pauses on delayed feedback and resumes only on a fresh owner turn");
    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);
    packetgenerator_worker_state_t *slot  = &fixture.worker_slots[0];
    packetgenerator_tstate_t       *state = tunnelGetState(fixture.sender);
    slot->packet_index_begin              = 0;
    setElapsedSchedule(state);
    fixture.next->fnPayloadU = pauseFromFirstPacket;
    tunnelPacketPrevDownstreamPause(fixture.next, fixture.packet_line);
    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);
    twfRequireEqualU32(fixture.trace.next_payload, 0, "startup ignored an early Pause");
    tunnelPacketPrevDownstreamResume(fixture.next, fixture.packet_line);
    tunnelPacketPrevDownstreamResume(fixture.next, fixture.packet_line);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequireEqualU32(fixture.trace.next_payload, 1, "producer sent ahead of queued Pause");
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequireEqualU32(fixture.trace.next_payload, 1, "producer resumed without permission");
    tunnelPacketPrevDownstreamResume(fixture.next, fixture.packet_line);
    tunnelPacketPrevDownstreamResume(fixture.next, fixture.packet_line);
    if (stop)
        packetgeneratorTunnelOnWorkerQuiesce(fixture.sender, 0);
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequireEqualU32(fixture.trace.next_payload, stop ? 1 : 2, "resume or quiescence lost its gate");
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_workers), stop ? 0 : 1, "wrong completion count");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: the deadline timer cannot be created or reset
// ---------------------------------------------------------------------------

static void caseDeadlineTimerFailure(bool rearm)
{
    twfSetCase(rearm ? "packetgenerator deadline timer reset failure"
                     : "packetgenerator deadline timer creation failure");
    tosResetProcessApi(true);

    packetgenerator_fixture_t fixture;
    fixtureSetup(&fixture);

    packetgenerator_worker_state_t *slot            = &fixture.worker_slots[0];
    packetgenerator_tstate_t       *state           = tunnelGetState(fixture.sender);
    const uint32_t                  timers_before   = fixture.env.loop->ntimers;
    const uint32_t                  recycles_before = twfRecycleCount();

    g_timer_add_fails = ! rearm;
    packetgeneratorStartWorker(&fixture.worker, fixture.sender, NULL, NULL);
    g_timer_add_fails = false;

    if (rearm)
    {
        // Fire the one-shot before the packet is due so its callback must reset it.
        twfRequire(slot->timer != NULL, "the initial timer was not armed");
        slot->timer->next_timeout = 0;
        g_timer_reset_fails       = true;
        discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(! g_timer_reset_fails, "the early callback did not attempt to reset the timer");
    }

    tosRequireAcceptedRequest(1);

    twfRequire(slot->stopped, "a timer failure must stop the worker");
    twfRequire(slot->timer == NULL, "the failed timer slot must stay NULL");
    twfRequireEqualU32((uint32_t) fixture.env.loop->ntimers, timers_before, "the loop retained a failed timer");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a timer failure must not send the pending packet");
    twfRequireEqualU32((uint32_t) slot->next_packet_index, 1, "a timer failure must not advance next_packet_index");
    twfRequireEqualU32(
        atomicLoadRelaxed(&state->completed_workers), 0, "a timer failure must not mark the worker complete");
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

    g_timer_add_fails = true;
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
    caseReentrantFinishStopsReadyBatch(0, false);
    for (unsigned i = kTunnelDispatchQuantum - 1; i <= kTunnelDispatchQuantum + 1; ++i)
    {
        caseReentrantFinishStopsReadyBatch(i, false);
        caseReentrantFinishStopsReadyBatch(i, true);
    }
    casePauseAndResume(false);
    casePauseAndResume(true);
    caseDeadlineTimerFailure(false);
    caseDeadlineTimerFailure(true);
    caseDueDeadlineTimerRearmAfterStopRequest();
    caseRefusedHandoffAborts();

    printf("packetgenerator_orderly_shutdown_test: all cases passed\n");
    return 0;
}
