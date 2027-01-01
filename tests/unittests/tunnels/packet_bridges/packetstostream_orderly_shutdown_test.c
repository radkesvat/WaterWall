/*
 * Covers: packetstostream heartbeat deadlines, stream replacement, and orderly shutdown.
 *
 * Setup: Real worker, line, timer, and neighbour code with a controlled monotonic clock in deadline cases.
 *
 * Cases: Timely, missing, and late PONGs, timer reuse, queued feedback, timer refusal and worker stop.
 *
 * CTest: waterwall.packetstostream_orderly_shutdown_test_unit
 */
/*
 * PacketsToStream sensitive-mode timeout timer failure injection.
 *
 * A sensitive-mode ping that cannot be supervised would leave its worker
 * waiting for a pong that no timer will ever time out. The heartbeat has been
 * built but not forwarded at that point, so the send path still owns it: it
 * must recycle that buffer, leave both the timer slot and the pong state
 * untouched, request an orderly shutdown and return without forwarding
 * anything or scheduling an output-line recreation.
 */
#include "PacketsToStream/structure.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_dispatch.h"
#include "wloop_internal.h"

// ---------------------------------------------------------------------------
// Timer and clock injection
// ---------------------------------------------------------------------------

static bool         g_timer_fails               = false;
static bool         g_timer_reset_requests_stop = false;
static bool         g_timer_reset_was_pending;
static unsigned int g_recreate_refusals;
static unsigned int g_recreate_submissions;
static uint64_t     g_now_us;
static uint64_t     g_deadline_arm_delay_us;

wtimer_t                 *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t                 *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t                 *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
wtimer_t                 *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
bool                      __real_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool                      __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
unsigned long long        __real_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void);
line_task_submit_result_e __real_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    if (g_timer_fails)
    {
        return NULL;
    }
    return __real_wtimerAdd(loop, cb, timeout_ms, repeat);
}

wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms)
{
    if (g_timer_fails)
    {
        return NULL;
    }
    wtimer_t *timer = __real_wtimerAddDeadline(loop, cb, delay_ms);
    g_now_us += g_deadline_arm_delay_us;
    return timer;
}

unsigned long long __wrap_getHRTimeUs(void)
{
    return g_now_us == 0 ? __real_getHRTimeUs() : g_now_us;
}

bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    g_timer_reset_was_pending = timer->pending;
    if (g_timer_reset_requests_stop)
    {
        g_timer_reset_requests_stop = false;
        twfRequire(wloopRequestQuiesce(weventGetLoop(timer)), "failed to request stop before timer reset");
    }
    return __real_wtimerReset(timer, timeout_ms);
}

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    g_recreate_submissions += 1U;
    if (g_recreate_refusals == 0)
    {
        return __real_lineScheduleTask(line, task, t, on_cancel);
    }

    --g_recreate_refusals;
    lineRef(line);
    if (on_cancel != NULL)
    {
        on_cancel(t, line, kLineTaskCancelEnqueueFailure);
    }
    lineUnref(line);
    return kLineTaskSubmitRejectedSettled;
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

enum
{
    kTestLargeBufferSize = 8192,
    kTestSmallBufferSize = kMaxAllowedPacketLength,
    kTestIntervalMs      = 50,
    kTestToleranceMs     = 150
};

typedef struct packetstostream_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *p2s;
    tunnel_t        *prev;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    line_t          *packet_line;
    line_t          *stream_line;
    wtimer_t        *timeout_timer_slot[1];
    wtimer_t        *worker_timer_slot[1];
    wtimer_t        *heartbeat_timer;
} packetstostream_fixture_t;

static void fixtureSetup(packetstostream_fixture_t *fixture, bool sensitive_mode)
{
    memoryZero(fixture, sizeof(*fixture));
    tosWorkerEnvSetup(&fixture->env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    fixture->p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(fixture->p2s != NULL, "failed to create the PacketsToStream tunnel");
    fixture->p2s->fnInitU       = packetstostreamTunnelUpstreamInit;
    fixture->p2s->fnPayloadD    = packetstostreamTunnelDownstreamPayload;
    fixture->p2s->fnEstD        = packetstostreamTunnelDownstreamEst;
    fixture->p2s->onLineCleanup = packetstostreamRetireOutputLine;
    fixture->p2s->onProtocolProgress = packetstostreamProgress;
    fixture->p2s->fnFinishD     = packetstostreamTunnelDownstreamFinish;
    fixture->p2s->fnPayloadU    = packetstostreamTunnelUpstreamPayload;
    fixture->next               = twfCreateNextTunnel(&fixture->trace);
    fixture->prev               = twfCreatePrevTunnel(&fixture->trace);
    tunnelBind(fixture->prev, fixture->p2s);
    tunnelBind(fixture->p2s, fixture->next);

    packetstostream_tstate_t *ts = tunnelGetState(fixture->p2s);
    ts->transport_offer          = kAddressContextTransportBoth;
    ts->sensitive_mode           = sensitive_mode;
    ts->interval_ms              = kTestIntervalMs;
    ts->tolerance_ms             = kTestToleranceMs;

    tunnel_t *path[]     = {fixture->prev, fixture->p2s, fixture->next};
    fixture->chain       = twfChainCreate(path, 3, true);
    fixture->packet_line = tunnelchainGetWorkerPacketLine(fixture->chain, 0);
    tunnelNextUpstreamInit(fixture->prev, fixture->packet_line);
    tosPumpWorker(&fixture->env, 0);
    const packetstostream_lstate_t *ls = lineGetState(fixture->packet_line, fixture->p2s);
    fixture->stream_line               = ls->line;
    twfRequire(fixture->stream_line != NULL && strcmp(fixture->trace.seq, "Ir") == 0,
               "opening did not attach one stream and release the packet source");
    fixture->trace = (twf_trace_t) {0};

    if (sensitive_mode)
    {
        ts->worker_timers         = fixture->worker_timer_slot;
        ts->worker_timeout_timers = fixture->timeout_timer_slot;
        fixture->heartbeat_timer =
            __real_wtimerAdd(getWorkerLoop(0), packetstostreamHeartbeatTimerCallback, kTestIntervalMs, INFINITE);
        twfRequire(fixture->heartbeat_timer != NULL, "failed to create the test heartbeat timer");
        weventSetUserData(fixture->heartbeat_timer, fixture->p2s);
        fixture->worker_timer_slot[0] = fixture->heartbeat_timer;
    }
    g_recreate_refusals = 0;
}

static void fixtureTeardown(packetstostream_fixture_t *fixture)
{
    twfBeginWorkerQuiesce(getWorker(0));
    packetstostreamTunnelOnWorkerQuiesce(fixture->p2s, 0, wwLifecycleProcessShutdown());
    twfRequire(fixture->worker_timer_slot[0] == NULL && fixture->timeout_timer_slot[0] == NULL,
               "worker quiescence retained a sensitive-mode timer");

    twfDrainWorkerDispatch(getWorker(0));
    packetstostreamTunnelOnWorkerStop(fixture->p2s, 0, wwLifecycleProcessShutdown());
    twfRequireLineStateZeroed(fixture->packet_line, fixture->p2s, "the owner retained packet state");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tosWorkerEnvTeardown(&fixture->env);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->p2s);
    tunnelDestroy(fixture->next);
    g_now_us = 0;
}

static void heartbeatFixtureSetup(packetstostream_fixture_t *fixture)
{
    g_now_us = 1000000;
    fixtureSetup(fixture, true);
    // The test decides when to send PINGs while the reply timer runs on the real loop.
    twfRequire(__real_wtimerReset(fixture->heartbeat_timer, 10 * kTestToleranceMs), "failed to defer heartbeat tick");
}

static void deliverPong(packetstostream_fixture_t *fixture, line_t *stream_line)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(stream_line));
    sbufSetLength(buf, kHeartbeatPacketSize);
    uint8_t *raw = sbufGetMutablePtr(buf);
    memoryZero(raw, IP_HLEN);
    raw[0] = 0x45;
    PUT_BE16(raw + 2, kHeartbeatPacketSize);
    raw[8] = 64;
    raw[9] = kHeartbeatProtocol;
    IPH_CHKSUM_SET((struct ip_hdr *) raw, inet_chksum(raw, IP_HLEN));
    memorySet(raw + IP_HLEN, kSensitivePongByte, kSensitivePayloadSize);
    tunnelPrevDownstreamPayload(fixture->next, stream_line, buf);
}

static packetstostream_fixture_t *g_flow_fixture;
static bool                       g_packet_source_paused;
static bool                       g_pause_during_init;
static unsigned                   g_est_during_init;
static bool                       g_finish_during_init;
static bool                       g_send_during_init;
static bool                       g_finish_during_payload;
static bool                       g_send_on_resume;
static bool                       g_finish_on_resume;

static sbuf_t *flowPacket(uint8_t tag)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(g_flow_fixture->packet_line));
    sbufSetLength(buf, IP_HLEN + 1);
    uint8_t *raw = sbufGetMutablePtr(buf);
    memoryZero(raw, IP_HLEN + 1);
    raw[0] = 0x45;
    PUT_BE16(raw + 2, IP_HLEN + 1);
    raw[8]       = 64;
    raw[9]       = 0xFD;
    raw[IP_HLEN] = tag;
    return buf;
}

static void closeFlowOutput(void)
{
    line_t *stream_line = g_flow_fixture->stream_line;
    twfRequire(stream_line != NULL, "the flow fixture must have an output line to close");
    lineRef(stream_line);
    // Exercise the lazy retry paths as well as the queued recreation entry point.
    g_recreate_refusals = 1;
    tunnelCloseFrom(g_flow_fixture->next, stream_line);
    twfRequire(! lineCanStartWork(stream_line, g_flow_fixture->next), "close must retire the stream terminal");
    lineUnref(stream_line);
    g_flow_fixture->stream_line = NULL;
}

static void flowNextInit(tunnel_t *t, line_t *l)
{
    twfNextInit(t, l);
    const packetstostream_tstate_t *ts = tunnelGetState(g_flow_fixture->p2s);
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == ts->transport_offer,
               "new output line changed the configured transport offer");
    g_flow_fixture->stream_line = l;
    if (g_finish_during_init)
    {
        g_finish_during_init = false;
        closeFlowOutput();
        return;
    }
    for (unsigned i = 0; i < g_est_during_init; ++i)
        tunnelPrevDownstreamEst(t, l);
    if (g_pause_during_init)
    {
        tunnelHoldPressure(g_flow_fixture->next, l, true);
        if (g_est_during_init != 0)
            tunnelReleaseUpstreamInput(g_flow_fixture->next, l);
        tunnelHoldPressure(g_flow_fixture->next, l, true);
    }
    if (g_send_during_init)
    {
        g_send_during_init = false;
        sbuf_t *packet     = flowPacket('B');
        PUT_BE16((uint8_t *) sbufGetMutablePtr(packet) + 10, 0x1234);
        tunnelNextUpstreamPayload(g_flow_fixture->prev, g_flow_fixture->packet_line, packet);
    }
}

static input_result_t flowNextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(! sbufGetRecalculateChecksum(buf), "packet repair request entered the serialized stream");
    twfRecordNextPayload(t, l, buf);
    if (g_finish_during_payload)
    {
        g_finish_during_payload = false;
        closeFlowOutput();
    }
    return kInputReady;
}

static void flowPrevPause(tunnel_t *t, line_t *l)
{
    twfRequire(l == g_flow_fixture->packet_line, "Pause must target the persistent packet line");
    g_packet_source_paused = true;
    twfPrevPause(t, l);
}

static void flowPrevResume(tunnel_t *t, line_t *l)
{
    twfRequire(l == g_flow_fixture->packet_line, "Resume must target the persistent packet line");
    g_packet_source_paused = false;
    twfPrevResume(t, l);
    if (g_send_on_resume)
    {
        g_send_on_resume = false;
        tunnelNextUpstreamPayload(g_flow_fixture->prev, l, flowPacket('B'));
    }
    if (g_finish_on_resume)
    {
        g_finish_on_resume      = false;
        g_finish_during_payload = true;
        tunnelNextUpstreamPayload(t, l, flowPacket('Z'));
    }
}

static void flowFixtureSetup(packetstostream_fixture_t *fixture, bool sensitive_mode)
{
    fixtureSetup(fixture, sensitive_mode);
    g_flow_fixture                 = fixture;
    g_packet_source_paused         = false;
    g_pause_during_init            = false;
    g_est_during_init              = 0;
    g_finish_during_init           = false;
    g_send_during_init             = false;
    g_finish_during_payload        = false;
    g_send_on_resume               = false;
    g_finish_on_resume             = false;
    fixture->next->fnInitU         = flowNextInit;
    fixture->next->fnPayloadU      = flowNextPayload;
    fixture->prev->fnPacketPauseD  = flowPrevPause;
    fixture->prev->fnPacketResumeD = flowPrevResume;
}

static void caseDroppedPacketConsumesChecksumRequest(void)
{
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        twfSetCase(mode == 0   ? "packetstostream oversized drop consumes checksum request"
                   : mode == 1 ? "packetstostream paused drop consumes checksum request"
                   : mode == 2 ? "packetstostream failed Init consumes checksum request"
                               : "packetstostream drops a packet whose checksum cannot be repaired");
        tosResetProcessApi(true);
        packetstostream_fixture_t fixture;
        flowFixtureSetup(&fixture, true);
        uint8_t captured[IP_HLEN + 1];
        fixture.trace.capture          = captured;
        fixture.trace.capture_capacity = sizeof(captured);

        sbuf_t *dropped;
        if (mode == 0)
        {
            dropped = bufferpoolGetLargeBuffer(lineGetBufferPool(fixture.packet_line));
            sbufSetLength(dropped, kMaxAllowedPacketLength + 1);
            memoryZero(sbufGetMutablePtr(dropped), sbufGetLength(dropped));
        }
        else
        {
            dropped = flowPacket('A');
            if (mode == 1)
                tunnelHoldPressure(fixture.next, fixture.stream_line, true);
            else if (mode == 2)
            {
                closeFlowOutput();
                g_finish_during_init = true;
            }
            else
                // The IPv4 length is correct but one byte cannot hold a UDP header.
                sbufGetMutablePtr(dropped)[9] = IP_PROTO_UDP;
        }
        sbufSetRecalculateChecksum(dropped, true);
        tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, dropped);
        twfRequireEqualU32(fixture.trace.capture_len, 0, "the refused packet was forwarded");
        if (mode == 1)
            tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);

        sbuf_t *next = flowPacket('B');
        PUT_BE16((uint8_t *) sbufGetMutablePtr(next) + 10, 0x1234);
        tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, next);
        twfRequireEqualU32(fixture.trace.capture_len, sizeof(captured), "the next packet was not forwarded");
        twfRequire(GET_BE16(captured + 10) == 0x1234,
                   "a dropped packet's checksum request modified the next unflagged packet");

        fixtureTeardown(&fixture);
        tosRequireNoProcessApiCall();
    }
}

static void caseInitReplyKeepsChecksumRequestOnItsPacket(void)
{
    twfSetCase("packetstostream Init reply cannot steal the current packet's checksum request");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, true);
    uint8_t captured[2 * (IP_HLEN + 1)];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    closeFlowOutput();
    g_send_during_init = true;

    sbuf_t *packet = flowPacket('A');
    PUT_BE16((uint8_t *) sbufGetMutablePtr(packet) + 10, 0x1234);
    sbufSetRecalculateChecksum(packet, true);
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, packet);
    twfRequireEqualU32(fixture.trace.capture_len, sizeof(captured), "Init reply did not deliver both packets");
    twfRequire(captured[IP_HLEN] == 'A' && captured[2 * IP_HLEN + 1] == 'B', "unexpected reentrant packet order");
    twfRequire(GET_BE16(captured + IP_HLEN + 1 + 10) == 0x1234,
               "Init reply consumed another packet's checksum request");
    twfRequire(inet_chksum(captured, IP_HLEN) == 0,
               "the original flagged packet was forwarded without checksum repair");

    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseReplacementReleasesPacketSource(void)
{
    for (unsigned int paused_init = 0; paused_init < 2; ++paused_init)
    {
        twfSetCase("packetstostream replacement retains only its own Pause");
        g_now_us = 1000000;
        tosResetProcessApi(true);
        packetstostream_fixture_t fixture;
        flowFixtureSetup(&fixture, true);
        packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);

        tunnelHoldPressure(fixture.next, fixture.stream_line, true);
        tunnelHoldPressure(fixture.next, fixture.stream_line, true);
        tunnelPrevDownstreamEst(fixture.next, fixture.stream_line);
        tunnelPrevDownstreamEst(fixture.next, fixture.stream_line);
        twfRequire(g_packet_source_paused, "repeated Est must not release packet-source Pause");
        closeFlowOutput();
        twfRequire(g_packet_source_paused, "reset must not resume a source without a replacement");

        g_pause_during_init = paused_init != 0;
        g_now_us += 1000;
        tosPumpWorker(&fixture.env, 0);
        twfRequire(ls->line == fixture.stream_line && fixture.stream_line != NULL,
                   "recreation must attach the newly initialized stream");
        twfRequire(g_packet_source_paused == (paused_init != 0),
                   "replacement must resume only if its Init left it unpaused");
        tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);
        tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);
        twfRequire(! g_packet_source_paused, "Resume must release the replacement's own Pause");
        twfRequire(strcmp(fixture.trace.seq, paused_init ? "ueeIur" : "ueeIr") == 0,
                   "repeated endpoint signals must be idempotent and preserve mapped Est");

        fixtureTeardown(&fixture);
        tosRequireNoProcessApiCall();
    }
}

static void caseLazyReplacementPreservesOutputOrder(void)
{
    for (unsigned int heartbeat = 0; heartbeat < 2; ++heartbeat)
    {
        twfSetCase("packetstostream settles current output before Resume releases newer packets");
        tosResetProcessApi(true);
        g_now_us = 1000000;
        packetstostream_fixture_t fixture;
        flowFixtureSetup(&fixture, true);
        packetstostream_tstate_t *ts = tunnelGetState(fixture.p2s);
        ts->transport_offer          = heartbeat ? kAddressContextTransportUdp : kAddressContextTransportTcp;
        uint8_t captured[128];
        fixture.trace.capture          = captured;
        fixture.trace.capture_capacity = sizeof(captured);
        tunnelHoldPressure(fixture.next, fixture.stream_line, true);
        closeFlowOutput();
        g_send_on_resume = true;

        if (heartbeat)
        {
            packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
        }
        else
        {
            tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('A'));
        }

        if (! heartbeat)
            discard wloopProcessEvents(getWorkerLoop(0), 0);
        const uint32_t first_length = heartbeat ? kHeartbeatPacketSize : IP_HLEN + 1;
        twfRequire(strcmp(fixture.trace.seq, "uIPrP") == 0,
                   "the active packet or ping must precede Resume and the packet it releases");
        twfRequireEqualU32(
            fixture.trace.capture_len, first_length + IP_HLEN + 1, "both complete packets must reach the replacement");
        twfRequire(captured[IP_HLEN] == (heartbeat ? kSensitivePingByte : 'A') &&
                       captured[first_length + IP_HLEN] == 'B',
                   "Resume must not reorder the active output and queued packet");
        twfRequire(! g_packet_source_paused, "lazy replacement must release the old stream's Pause");

        if (! heartbeat)
        {
            /* A second closure needs its own retry. */
            const unsigned int submissions = g_recreate_submissions;
            tunnelHoldPressure(fixture.next, fixture.stream_line, true);
            closeFlowOutput();
            twfRequire(g_recreate_submissions == submissions + 1, "the second closure needs a new attempt");
        }
        g_now_us += 1000;
        tosPumpWorker(&fixture.env, 0);
        twfRequire(strcmp(fixture.trace.seq, heartbeat ? "uIPrP" : "uIPrPuIr") == 0,
                   "the pending retry must recreate exactly once if the replacement has also closed");

        fixtureTeardown(&fixture);
        tosRequireNoProcessApiCall();
    }
}

static void releaseInputOnEst(tunnel_t *t, line_t *packet_line)
{
    twfPrevEst(t, packet_line);
    if (g_flow_fixture->trace.prev_est == g_est_during_init)
        tunnelNextUpstreamPayload(t, packet_line, flowPacket('A'));
}

static input_result_t pauseOnInitialInput(tunnel_t *t, line_t *stream_line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(t, stream_line, buf);
    tunnelHoldPressure(t, stream_line, true);
    return kInputReady;
}

static void caseEstOnPacketLineBlocksReplacement(void)
{
    twfSetCase("carrier waits for packet-side Est consequences across the dispatch yield");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    fixture.prev->fnEstD     = releaseInputOnEst;
    fixture.next->fnPayloadU = pauseOnInitialInput;
    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    closeFlowOutput();
    // Init opens the stream, then stream and packet Est alternate. The
    // final packet-side reply lands just beyond the first quantum.
    g_est_during_init = kTunnelDispatchQuantum / 2;
    tunnelNextUpstreamInit(fixture.prev, fixture.packet_line);
    twfRequire(lineRunnableEventCount(fixture.packet_line) > 0 && lineRunnableEventCount(fixture.stream_line) == 0,
               "fixture failed to leave packet Est waiting across the yield");
    tosPumpWorker(&fixture.env, 0);
    twfRequire(fixture.trace.next_payload == 1 && g_packet_source_paused && ! strchr(fixture.trace.seq, 'r'),
               "replacement Resume overtook a packet-side reply to Est");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseReleaseAfterParkedPacket(void)
{
    twfSetCase("packet source Resume waits for a parked stream handoff");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    // The packet handoff crosses lines. Hold the receiver before the
    // operation returns so its first packet is still waiting in WW.
    wloopEnterOperation();
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('A'));
    tunnelHoldUpstreamInput(fixture.next, fixture.stream_line);
    wloopLeaveOperation(getCurrentWorkerLoop());
    twfRequire(linePayloadParked(fixture.stream_line, true) && g_packet_source_paused &&
                   fixture.trace.next_payload == 0 && ! strchr(fixture.trace.seq, 'r'),
               "Resume overtook the stream handoff");
    tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);
    twfRequire(! g_packet_source_paused && fixture.trace.next_payload == 1 && strcmp(fixture.trace.seq, "uPr") == 0,
               "stream delivery stranded the packet producer");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void reholdCarrier(tunnel_t *t, line_t *line)
{
    packetstostream_fixture_t *f = g_flow_fixture;
    twfRequire(t == f->next && line == f->stream_line, "renewed hold on the wrong carrier");
    if (tunnelConsumerPaused(f->p2s, line, true))
    {
        twfRequire(g_packet_source_paused, "packet release ignored the renewed carrier hold");
        tunnelReleaseUpstreamInput(t, line);
        return;
    }
    // Put the final release behind the packet release but ahead of
    // the pressure notification woken by the renewed carrier hold.
    twfRequire(tunnelRequestTurn(t, line, true, false), "could not schedule the last carrier release");
    tunnelHoldPressure(t, line, true);
}

static void caseCarrierReholdsBeforePacketRelease(void)
{
    twfSetCase("a carrier hold observed during packet release cannot strand the source");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    twfRequire(g_packet_source_paused, "carrier did not stop the packet source");

    fixture.next->onProtocolProgress = reholdCarrier;
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);
    twfRequire(tunnelRequestTurn(fixture.next, fixture.stream_line, true, false),
               "could not schedule the renewed carrier hold");
    wloopLeaveOperation(getCurrentWorkerLoop());
    twfRequire(! tunnelNotifyPending(fixture.next, fixture.stream_line, true, kNotifyTurn) &&
                   ! g_packet_source_paused && strcmp(fixture.trace.seq, "ur") == 0,
               "the final carrier release stranded or prematurely resumed the packet source");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseCarrierPressure(bool remote_pause)
{
    twfSetCase("a blocked carrier throttles a packet burst before dispatcher overflow");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    // A packet batch can fill the carrier before the worker switches lines.
    wloopEnterOperation();
    // Choose tiny packets with enough backing storage for the fourth
    // queued handoff to cross Payload high water but stay below 4 MiB.
    const size_t high = kLinePayloadLimit / 2;
    for (unsigned i = 0; i < 4; ++i)
    {
        twfRequire(! g_packet_source_paused, "carrier paused before its fourth handoff");
        sbuf_t *packet = flowPacket('A');
        sbuf_t *large  = bufferpoolGetBestFit(lineGetBufferPool(fixture.packet_line), high / 4, 0);
        sbufConcatNoCheck(large, packet);
        lineReuseBuffer(fixture.packet_line, packet);
        tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, large);
    }
    const buffer_budget_cost_t cost = lineQueuedCost(fixture.stream_line, true);
    twfRequire(cost.charge >= high && cost.charge < kLineQueueLimit / 2 && cost.bytes == 4 * (IP_HLEN + 1),
               "carrier did not reach the intended charge boundary");
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    twfRequire(ls->paused && fixture.trace.next_payload == 0,
               "the packet producer ran through carrier storage pressure");
    if (remote_pause)
        tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    wloopLeaveOperation(getCurrentWorkerLoop());
    twfRequire(strchr(fixture.trace.seq, 'u') && g_packet_source_paused == remote_pause &&
                   fixture.trace.next_payload == 4,
               "the carrier lost accepted packets or cleared the remote Pause");
    if (remote_pause)
        tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);
    twfRequire(! g_packet_source_paused, "the carrier stranded the packet producer");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseInitialIdleAndBacklog(void)
{
    twfSetCase("carrier replacement and packet high water require only one Resume");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    closeFlowOutput();

    // The replacement and a large first allocation share a worker batch.
    // The normal line and packet line can both settle before the release.
    wloopEnterOperation();
    packetstostreamOpenOutputLine(fixture.p2s, fixture.packet_line);
    twfRequire(fixture.stream_line != NULL && ! strchr(fixture.trace.seq, 'r'),
               "replacement did not leave its packet release pending");
    sbuf_t *packet = flowPacket('A');
    sbuf_t *large  = bufferpoolGetBestFit(lineGetBufferPool(fixture.packet_line), kLinePayloadLimit / 2, 0);
    sbufConcatNoCheck(large, packet);
    lineReuseBuffer(fixture.packet_line, packet);
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, large);
    wloopLeaveOperation(getCurrentWorkerLoop());
    tosPumpWorker(&fixture.env, 0);

    const char *resume = strchr(fixture.trace.seq, 'r');
    twfRequire(! g_packet_source_paused && fixture.trace.next_payload == 1 && strchr(fixture.trace.seq, 'u') &&
                   resume && ! resume[1],
               "expected a single Resume after high water and the accepted handoff");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void casePauseAfterQueuedInit(void)
{
    for (unsigned count = 63; count <= 65; ++count)
    {
        twfSetCase("a late Pause during queued Init suppresses recovery Resume");
        tosResetProcessApi(true);
        packetstostream_fixture_t fixture;
        flowFixtureSetup(&fixture, false);
        tunnelHoldPressure(fixture.next, fixture.stream_line, true);
        closeFlowOutput();
        g_est_during_init   = count;
        g_pause_during_init = true;
        tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('A'));
        twfRequire(fixture.trace.next_payload == 1, "initial bytes did not follow queued Init");
        tosPumpWorker(&fixture.env, 0);
        twfRequire(fixture.trace.prev_est == count && g_packet_source_paused && strchr(fixture.trace.seq, 'r') == NULL,
                   "an early Resume released the producer before Init feedback");
        tunnelReleaseUpstreamInput(fixture.next, fixture.stream_line);
        twfRequire(! g_packet_source_paused, "the current carrier could not release its own Pause");
        fixtureTeardown(&fixture);
        tosRequireNoProcessApiCall();
    }
}

static void ignoreEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void queueCarrierInit(tunnel_t *t, line_t *packet_line)
{
    // An independent carrier can run while the packet controls rotate.
    for (unsigned i = 0; i < 4096; ++i)
        tunnelPrevDownstreamEst(t, packet_line);
    packetstostreamOpenOutputLine(t, packet_line);
}

static void caseQueuedInitAfterBacklog(void)
{
    twfSetCase("queued carrier Init keeps the replacement attached until the packet backlog drains");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    closeFlowOutput();
    fixture.prev->fnEstD = ignoreEst;
    fixture.p2s->fnInitU = queueCarrierInit;
    tunnelNextUpstreamInit(fixture.prev, fixture.packet_line);
    const packetstostream_lstate_t *ls          = lineGetState(fixture.packet_line, fixture.p2s);
    line_t                         *replacement = ls->line;
    twfRequire(replacement != NULL && fixture.stream_line == replacement && fixture.trace.next_init == 1 &&
                   lineRunnableEventCount(fixture.packet_line) != 0 && g_packet_source_paused,
               "carrier Init starved behind the packet backlog or released pressure during startup");
    fixture.p2s->fnInitU = packetstostreamTunnelUpstreamInit;
    for (unsigned i = 0; i < 10; ++i)
        tosPumpWorker(&fixture.env, 0);
    twfRequire(lineRunnableEventCount(fixture.packet_line) == 0 && ls->line == replacement &&
                   fixture.stream_line == replacement && ! g_packet_source_paused &&
                   strcmp(fixture.trace.seq, "uIr") == 0,
               "queued carrier Init did not release its source exactly once");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseReplacementCallbacksMayClose(void)
{
    twfSetCase("packetstostream replacement callbacks can close their owned stream");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, true);
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    closeFlowOutput();

    g_finish_during_init = true;
    tunnelNextUpstreamInit(fixture.prev, fixture.packet_line);
    twfRequire(ls->line == NULL && g_packet_source_paused, "failed Init must not resume the packet source");
    g_finish_during_payload = true;
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('A'));
    twfRequire(ls->line == NULL && g_packet_source_paused,
               "a payload-closed replacement must not resume the packet source");
    g_finish_on_resume = true;
    tunnelNextUpstreamInit(fixture.prev, fixture.packet_line);
    twfRequire(ls->line == NULL && fixture.stream_line == NULL, "Resume can release a packet that closes the stream");
    twfRequire(strcmp(fixture.trace.seq, "uIIPIrP") == 0, "closed replacements must receive no later callbacks");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    twfRequire(ls->line != NULL && ls->line == fixture.stream_line && strcmp(fixture.trace.seq, "uIIPIrPIr") == 0,
               "the next turn did not open exactly one fresh replacement");
    twfRequire(lineIsAlive(fixture.packet_line), "replacement closure must preserve the persistent packet line");

    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

// ---------------------------------------------------------------------------
// Sensitive-mode heartbeat behavior
// ---------------------------------------------------------------------------

static void caseHealthyPingArmsTheTimer(void)
{
    twfSetCase("packetstostream sensitive ping with a working timer");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    fixtureSetup(&fixture, true);

    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);

    tosRequireNoProcessApiCall();
    twfRequireEqualU32(fixture.trace.next_payload, 1, "a healthy ping must be forwarded once");
    twfRequire(fixture.timeout_timer_slot[0] != NULL, "a healthy ping must arm the timeout timer");

    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    twfRequire(ls->awaiting_pong, "a healthy ping must publish awaiting_pong");
    twfRequire(ls->paused, "a due heartbeat must pass through Pause without releasing packet admission");

    weventSetUserData(fixture.timeout_timer_slot[0], NULL);
    wtimerDelete(fixture.timeout_timer_slot[0]);
    fixture.timeout_timer_slot[0] = NULL;

    fixtureTeardown(&fixture);
}

static void caseTimelyPongAfterStaleCache(void)
{
    twfSetCase("packetstostream prompt PONG after pre-send worker delay");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    heartbeatFixtureSetup(&fixture);
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);

    // Simulate earlier work in the same loop turn, leaving its cached clock behind.
    g_now_us += (kTestToleranceMs + 50) * 1000ULL;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    twfRequireEqualU32(fixture.trace.next_payload, 1, "the delayed worker must still send a PING");
    twfRequire(ls->awaiting_pong, "the first PING must start a wait");

    g_now_us += 20 * 1000ULL;
    discard wloopProcessEvents(fixture.env.loops[0], 0);
    deliverPong(&fixture, fixture.stream_line);
    twfRequire(! ls->awaiting_pong, "the timely PONG must clear the wait");
    twfRequire(ls->line == fixture.stream_line && lineIsAlive(fixture.stream_line),
               "pre-send worker time must not shorten the PONG tolerance");

    twfRequire(fixture.timeout_timer_slot[0] != NULL, "a timely PONG must allow its timer to wake harmlessly");
    g_now_us = fixture.timeout_timer_slot[0]->next_timeout;
    discard wloopProcessEvents(fixture.env.loops[0], 0);
    twfRequire(fixture.timeout_timer_slot[0] == NULL, "the obsolete wake must release its timer slot");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a timely PONG must preserve the same stream");

    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseDeadlineRetiresStream(bool deliver_at_deadline)
{
    twfSetCase(deliver_at_deadline ? "packetstostream PONG at the deadline" : "packetstostream missing PONG");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    heartbeatFixtureSetup(&fixture);
    packetstostream_lstate_t *ls              = lineGetState(fixture.packet_line, fixture.p2s);
    line_t                   *original_stream = fixture.stream_line;
    lineRef(original_stream);

    // In the missing-PONG case the timer arms half a millisecond before handoff.
    g_deadline_arm_delay_us = deliver_at_deadline ? 0 : 500;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    g_deadline_arm_delay_us    = 0;
    const uint64_t deadline_us = g_now_us + kTestToleranceMs * 1000ULL;
    twfRequire(ls->awaiting_pong && ls->pong_deadline_us == deadline_us,
               "PING handoff must start a full reply interval");
    tunnelHoldPressure(fixture.next, original_stream, true);

    wtimer_t *timer = fixture.timeout_timer_slot[0];
    twfRequire(timer != NULL, "the PING must have a timeout timer");
    if (deliver_at_deadline)
    {
        // No loop step here. The parser must observe the boundary even with a stale cache.
        g_now_us = deadline_us;
        deliverPong(&fixture, original_stream);
    }
    else
    {
        g_now_us = timer->next_timeout;
        twfRequire(g_now_us < deadline_us, "the fixture must make the timer wake before the reply deadline");
        discard wloopProcessEvents(fixture.env.loops[0], 0);
        twfRequire(ls->awaiting_pong && lineIsAlive(original_stream), "an early wake must preserve the wait");
        twfRequire(fixture.timeout_timer_slot[0] == timer && timer->next_timeout == g_now_us + 1000,
                   "an early wake must rearm for the remaining partial millisecond");
        g_now_us = timer->next_timeout;
        discard wloopProcessEvents(fixture.env.loops[0], 0);
    }

    twfRequire(! lineIsAlive(original_stream) && ! ls->awaiting_pong, "expiry must retire the original stream");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "expiry must finish the original stream exactly once");
    twfRequire(lineIsAlive(fixture.packet_line), "expiry must preserve the chain-owned packet line");

    tosPumpWorker(&fixture.env, 0);
    fixture.stream_line = ls->line;
    twfRequire(fixture.stream_line != NULL && fixture.stream_line != original_stream &&
                   lineIsAlive(fixture.stream_line),
               "expiry must produce a live replacement stream");
    lineUnref(original_stream);
    twfRequireEqualU32(fixture.trace.next_init, 1, "expiry must initialize one replacement stream");
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    twfRequire(ls->awaiting_pong, "the replacement must be able to start a new wait");
    twfRequireEqualU32(fixture.trace.next_payload, 2, "the replacement must send a new PING");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "the old wait must not finish the replacement");

    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void casePongWakeAtCarrierDeadline(void)
{
    twfSetCase("packetstostream rejects an early PONG wake at the carrier close deadline");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    heartbeatFixtureSetup(&fixture);
    packetstostream_lstate_t *ls     = lineGetState(fixture.packet_line, fixture.p2s);
    line_t                   *stream = fixture.stream_line;
    lineRef(stream);

    // The timer is due half a millisecond before PONG expiry. Hold the
    // reply and Finish at the reader so the carrier is still attached.
    g_deadline_arm_delay_us = 500;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    g_deadline_arm_delay_us = 0;
    tunnelHoldDownstreamInput(fixture.p2s, stream);
    deliverPong(&fixture, stream);
    const uint32_t previous_timeout = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms    = kTestToleranceMs;
    tunnelCloseFrom(fixture.next, stream);
    GSTATE.line_close_timeout_ms = previous_timeout;

    wtimer_t *timer = fixture.timeout_timer_slot[0];
    twfRequire(timer && timer->next_timeout == twfCloseDeadlineMS(stream) * 1000U &&
                   timer->next_timeout < ls->pong_deadline_us && lineCanStartWork(stream, fixture.p2s) &&
                   tunnelReceiverPayloadPending(fixture.p2s, stream, false),
               "expected a parked Finish and early PONG wake before the closing sweep");
    g_now_us = timer->next_timeout;
    discard wloopProcessEvents(fixture.env.loops[0], 0);
    twfRequire(stream->aborting && ! lineIsAlive(stream) && ! fixture.timeout_timer_slot[0] && ! ls->awaiting_pong &&
                   lineIsAlive(fixture.packet_line),
               "the PONG wake rearmed on an expired normal carrier");
    twfReleaseObservedLine(stream);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseSecondPingSupersedesPendingWake(void)
{
    twfSetCase("packetstostream second PING supersedes a pending wake");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    heartbeatFixtureSetup(&fixture);
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    wtimer_t *timer = fixture.timeout_timer_slot[0];
    twfRequire(timer != NULL, "the first PING must have a timeout timer");

    g_now_us += 20 * 1000ULL;
    deliverPong(&fixture, fixture.stream_line);
    twfRequire(! ls->awaiting_pong, "the first PONG must clear its wait");

    // Both timers become pending in the same turn. The later heartbeat is dispatched first.
    wloopUpdateTime(fixture.env.loops[0]);
    const uint32_t next_tick_ms = (uint32_t) ((timer->next_timeout - g_now_us) / 1000) + 1;
    twfRequire(__real_wtimerReset(fixture.heartbeat_timer, next_tick_ms), "failed to position the next heartbeat tick");
    g_now_us                  = fixture.heartbeat_timer->next_timeout;
    g_timer_reset_was_pending = false;
    discard wloopProcessEvents(fixture.env.loops[0], 0);

    twfRequire(g_timer_reset_was_pending, "the second PING must reuse the already pending reply timer");
    twfRequireEqualU32(fixture.trace.next_payload, 2, "the second PING must be forwarded once");
    twfRequire(ls->awaiting_pong && fixture.timeout_timer_slot[0] == timer,
               "the earlier wake must preserve the second wait and timer");

    g_now_us += (kTestToleranceMs - 1) * 1000ULL;
    deliverPong(&fixture, fixture.stream_line);
    twfRequire(! ls->awaiting_pong, "the second PONG must clear its wait");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "both timely PONGs must preserve the stream");

    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static input_result_t replyDuringPing(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(packetstostreamFrameMatchesFillByte(buf, kSensitivePingByte), "expected a PING before the reply");
    twfRecordNextPayload(t, l, buf);
    packetstostream_lstate_t *ls = lineGetState(g_flow_fixture->packet_line, g_flow_fixture->p2s);
    twfRequire(ls->awaiting_pong, "the wait must be published before the PING handoff");
    deliverPong(g_flow_fixture, l);
    twfRequire(ls->awaiting_pong && lineRunnableEventCount(l) != 0, "the PONG interrupted its triggering handoff");
    return kInputReady;
}

static void caseHeartbeatFeedback(void)
{
    twfSetCase("packetstostream PING feedback settles at the timer or direct root boundary");
    tosResetProcessApi(true);

    g_now_us = 1000000;
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, true);
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    fixture.next->fnPayloadU     = replyDuringPing;
    g_now_us                     = fixture.heartbeat_timer->next_timeout;
    twfRequire(wloopProcessEvents(fixture.env.loops[0], 0) >= 0 && fixture.trace.next_payload == 1,
               "the timer wake did not hand off one PING");
    twfRequire(! ls->awaiting_pong && ls->line == fixture.stream_line,
               "a queued PONG must complete the wait without closing the stream");

    fixture.next->fnPayloadU = flowNextPayload;
    g_finish_during_payload  = true;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    twfRequire(ls->line == NULL && ! ls->awaiting_pong && fixture.timeout_timer_slot[0] == NULL,
               "a queued Finish must close the stream and clear its wait and timer");
    twfRequire(lineIsAlive(fixture.packet_line), "a queued Finish must preserve the packet line");

    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: the timeout timer cannot be created
// ---------------------------------------------------------------------------

static void caseTimeoutTimerFailure(void)
{
    twfSetCase("packetstostream sensitive timeout timer failure");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    fixtureSetup(&fixture, true);

    const uint32_t recycles_before = twfRecycleCount();

    g_timer_fails = true;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    g_timer_fails = false;

    tosRequireAcceptedRequest(1);

    // The heartbeat was built and is still owned by the send path, so it is
    // recycled exactly once and never handed to the next tunnel.
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the heartbeat must be recycled exactly once");
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the unsupervised heartbeat must not be forwarded");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a timer failure must not finish the output line");

    // The pong state was never published, so nothing waits for a pong that can
    // no longer time out, and the slot stays empty for worker-stop cleanup.
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    twfRequire(! ls->awaiting_pong, "a failed arm must not publish awaiting_pong");
    twfRequire(ls->ping_sent_at_us == 0 && ls->pong_deadline_us == 0, "a failed arm must not publish timestamps");
    twfRequire(! ls->recreation_queued && ! wloopDeferPending(&ls->recreate_retry),
               "a timer failure must not schedule an output-line recreation");
    twfRequire(fixture.timeout_timer_slot[0] == NULL, "the timeout timer slot must stay NULL");
    twfRequire(ls->line == fixture.stream_line, "a timer failure must not drop the output line");

    fixtureTeardown(&fixture);
}

static void caseTimeoutTimerReuseAfterStopRequest(void)
{
    twfSetCase("packetstostream final admitted heartbeat reuses its timer after a stop request");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    heartbeatFixtureSetup(&fixture);
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
    deliverPong(&fixture, fixture.stream_line);
    wtimer_t *timeout = fixture.timeout_timer_slot[0];
    twfRequire(timeout != NULL && ! ls->awaiting_pong, "a completed heartbeat must leave a timer to reuse");

    g_timer_reset_requests_stop = true;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);

    tosRequireNoProcessApiCall();
    twfRequire(! wloopIsQuiescing(fixture.env.loops[0]), "a stop request closed admission inside the heartbeat");
    twfRequireEqualU32(fixture.trace.next_payload, 2, "the admitted heartbeat failed to forward its second PING");
    twfRequire(ls->awaiting_pong && ls->ping_sent_at_us != 0 && ls->pong_deadline_us > ls->ping_sent_at_us,
               "the admitted heartbeat did not publish its reply deadline");
    twfRequire(fixture.timeout_timer_slot[0] == timeout, "the admitted heartbeat failed to reuse its timer");
    twfRequire(ls->line == fixture.stream_line && lineIsAlive(fixture.stream_line),
               "the admitted heartbeat lost its stream");

    wloopBeginQuiesce(fixture.env.loops[0]);
    fixtureTeardown(&fixture);
}

static void caseDueTimeoutTimerRearmAfterStopRequest(void)
{
    twfSetCase("packetstostream final admitted timeout callback rearms after a stop request");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    heartbeatFixtureSetup(&fixture);

    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    ls->awaiting_pong            = true;
    ls->ping_sent_at_us          = g_now_us;
    ls->pong_deadline_us         = g_now_us + kTestToleranceMs * 1000ULL;

    wloop_t  *loop  = fixture.env.loops[0];
    wtimer_t *timer = __real_wtimerAddDeadline(loop, packetstostreamTimeoutTimerCallback, 1);
    twfRequire(timer != NULL, "failed to create the timeout timer fixture");
    fixture.timeout_timer_slot[0] = timer;
    weventSetUserData(timer, fixture.p2s);

    const uint32_t timers_before = wloopNTimers(loop);
    g_now_us                     = timer->next_timeout;
    g_timer_reset_requests_stop  = true;
    discard wloopProcessEvents(loop, 0);

    tosRequireNoProcessApiCall();
    twfRequire(! wloopIsQuiescing(loop), "a stop request closed admission inside the timeout callback");
    twfRequire(fixture.timeout_timer_slot[0] == timer, "the admitted reset lost its timeout timer slot");
    twfRequire(ls->awaiting_pong && ls->ping_sent_at_us != 0 && ls->pong_deadline_us > ls->ping_sent_at_us,
               "the admitted reset did not preserve the supervised reply wait");
    twfRequire(ls->line == fixture.stream_line && lineIsAlive(fixture.stream_line),
               "the admitted reset lost its stream");
    twfRequireEqualU32(wloopNTimers(loop), timers_before, "the admitted reset failed to retain the due timer");

    wloopBeginQuiesce(loop);
    fixtureTeardown(&fixture);
}

static void caseRecreationOrdersQueuedPackets(void)
{
    twfSetCase("stream recreation preserves its place between queued packet deliveries");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    uint8_t captured[IP_HLEN + 1];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);

    twfRequire(
        lineScheduleTaskWithBuf(fixture.packet_line, tunnelNextUpstreamPayload, fixture.prev, flowPacket('A'), NULL) ==
            kLineTaskSubmitAcceptedAsync,
        "first packet submission failed");
    tunnelCloseFrom(fixture.next, fixture.stream_line);
    fixture.stream_line = NULL;
    twfRequire(
        lineScheduleTaskWithBuf(fixture.packet_line, tunnelNextUpstreamPayload, fixture.prev, flowPacket('B'), NULL) ==
            kLineTaskSubmitAcceptedAsync,
        "second packet submission failed");
    tosPumpWorker(&fixture.env, 0);
    // Replacement still precedes B in this message batch. Its pressure
    // release waits for B and all feedback from the batch to settle.
    twfRequire(strcmp(fixture.trace.seq, "IPr") == 0 && fixture.trace.capture_len == sizeof(captured) &&
                   captured[IP_HLEN] == 'B',
               "only the packet queued after stream recreation should reach the replacement");

    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void casePausedRecreationAfterRefusedPost(bool stop_before_retry)
{
    twfSetCase(stop_before_retry ? "worker shutdown cancels a refused-post recreation deferral"
                                 : "a paused packet source resumes after a refused recreation post");
    tosResetProcessApi(true);

    g_now_us = 1000000;
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);

    tunnelHoldPressure(fixture.next, fixture.stream_line, true);
    const unsigned int submissions = g_recreate_submissions;
    closeFlowOutput();
    twfRequireEqualU32(g_recreate_submissions - submissions, 1, "Finish must submit one recreation attempt");
    twfRequire(g_recreate_refusals == 0 && g_packet_source_paused && ls->line == NULL,
               "the refused post must leave the paused producer waiting for a later turn");
    twfRequire(wloopDeferPending(&ls->recreate_retry) && wloopNTimers(getWorkerLoop(0)) == 1 &&
                   getWorker(0)->dispatch.closing && localidletableGetItemCount(getWorker(0)->dispatch.closing) == 0,
               "a refused post needs a local retry and only the empty worker closing table's timer");

    if (stop_before_retry)
    {
        twfRequire(wloopRequestQuiesce(getWorkerLoop(0)), "failed to request worker stop");
        twfBeginWorkerQuiesce(getWorker(0));
        packetstostreamTunnelOnWorkerQuiesce(fixture.p2s, 0, wwLifecycleProcessShutdown());
        twfRequire(! wloopDeferPending(&ls->recreate_retry), "worker Quiesce retained the retry");
        twfDrainWorkerDispatch(getWorker(0));
        packetstostreamTunnelOnWorkerStop(fixture.p2s, 0, wwLifecycleProcessShutdown());
    }

    discard wloopProcessEvents(getWorkerLoop(0), 0);
    if (stop_before_retry)
    {
        twfRequire(strcmp(fixture.trace.seq, "u") == 0, "worker shutdown admitted a replacement or resumed the source");
        twfRequireLineStateZeroed(fixture.packet_line, fixture.p2s, "worker Stop retained recreation state");
    }
    else
    {
        twfRequire(ls->line != NULL && ls->line == fixture.stream_line && ! g_packet_source_paused,
                   "the retry failed to attach a replacement and resume the producer");
        twfRequire(strcmp(fixture.trace.seq, "uIr") == 0, "expected exactly one replacement Init followed by Resume");
    }
    twfRequire(twfLineRefCount(fixture.packet_line) == 1, "recreation retained its packet-line reference");

    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

// ---------------------------------------------------------------------------
// Owned normal lines must be dead before chain-pool teardown
// ---------------------------------------------------------------------------

static void caseWorkerStopClosesOwnedOutputLine(void)
{
    twfSetCase("packetstostream worker stop closes its output line");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    fixtureSetup(&fixture, true);

    lineRef(fixture.stream_line);
    twfRequire(tunnelNotifyPending(fixture.p2s, fixture.stream_line, true, kNotifyPressure),
               "expected a pending carrier pressure notification");
    twfBeginWorkerQuiesce(getWorker(0));
    twfRequire(! tunnelNotifyPending(fixture.p2s, fixture.stream_line, true, kNotifyPressure),
               "dispatcher left carrier pressure pending before worker quiesce");
    packetstostreamTunnelOnWorkerQuiesce(fixture.p2s, 0, wwLifecycleProcessShutdown());
    twfDrainWorkerDispatch(getWorker(0));
    packetstostreamTunnelOnWorkerStop(fixture.p2s, 0, wwLifecycleProcessShutdown());

    tosRequireNoProcessApiCall();
    twfRequire(! lineIsAlive(fixture.stream_line) && ! fixture.trace.next_finish,
               "worker stop did not abort the owned stream without callbacks");
    twfReleaseObservedLine(fixture.stream_line);

    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    twfRequire(ls->line == NULL, "worker stop retained the owned output line in packet-line state");
    twfRequire(! ls->recreation_queued && ! wloopDeferPending(&ls->recreate_retry),
               "worker stop left output-line recreation scheduled");
    twfRequireLineStateZeroed(fixture.packet_line, fixture.p2s, "worker stop retained packet-line parser state");

    /* onWorkerStop performed the owner's logical and physical release. */
    fixture.stream_line = NULL;
    fixtureTeardown(&fixture);
}

static void stopDuringPacketWake(wevent_t *event)
{
    packetstostream_fixture_t *fixture = weventGetUserdata(event);
    twfRequire(wloopRequestQuiesce(getWorkerLoop(0)), "failed to request worker stop");
    tunnelNextUpstreamPayload(fixture->prev, fixture->packet_line, flowPacket('A'));
}

static void secondPacketInWake(wevent_t *event)
{
    packetstostream_fixture_t *fixture = weventGetUserdata(event);
    twfRequire(fixture->trace.next_payload == 0, "carrier output interrupted the admitted stop wake");
    tunnelNextUpstreamPayload(fixture->prev, fixture->packet_line, flowPacket('B'));
}

static void caseAdmittedStopWake(void)
{
    twfSetCase("packetstostream preserves both packets in the admitted stop wake");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    uint8_t bytes[2 * (IP_HLEN + 1)];
    fixture.trace.capture          = bytes;
    fixture.trace.capture_capacity = sizeof(bytes);
    wloop_t *loop                  = getWorkerLoop(0);
    wevent_t stop                  = {.cb = stopDuringPacketWake, .userdata = &fixture};
    wevent_t send                  = {.cb = secondPacketInWake, .userdata = &fixture};
    twfRequire(wloopPostEvent(loop, &stop) && wloopPostEvent(loop, &send) && wloopProcessEvents(loop, 0) >= 0,
               "failed to run stop wake");
    twfRequire(fixture.trace.next_payload == 2 && bytes[IP_HLEN] == 'A' && bytes[2 * IP_HLEN + 1] == 'B',
               "stop interrupted or reordered carrier output");
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseShutdownRefusesReplacement(void)
{
    twfSetCase("packetstostream drops final packet output when shutdown has no live stream");
    tosResetProcessApi(true);

    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, true);
    workerMessagesCloseAdmission(getWorker(0));
    twfRequire(wloopRequestQuiesce(getWorkerLoop(0)), "failed to request worker stop");
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('A'));
    twfRequireEqualU32(fixture.trace.next_payload, 1, "the admitted wake lost its last packet");
    wloopBeginQuiesce(getWorkerLoop(0));
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('B'));
    twfRequireEqualU32(fixture.trace.next_payload, 1, "quiescence allowed a new packet to the attached stream");

    line_t *closed = fixture.stream_line;
    lineRef(closed);
    tunnelCloseFrom(fixture.next, closed);
    twfRequire(! lineIsAlive(closed), "the output owner must settle Abort before returning");
    lineUnref(closed);
    fixture.stream_line = NULL;

    packetstostream_lstate_t *ls = lineGetState(fixture.packet_line, fixture.p2s);
    twfRequire(! ls->recreation_queued && ! wloopDeferPending(&ls->recreate_retry),
               "worker refusal must settle the queued recreation attempt");
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('C'));
    twfRequire(ls->line == NULL, "final packet must not open a replacement during drain");

    packetstostreamTunnelOnWorkerStop(fixture.p2s, 0, wwLifecycleProcessShutdown());
    tunnelNextUpstreamPayload(fixture.prev, fixture.packet_line, flowPacket('D'));
    twfRequireLineStateZeroed(fixture.packet_line, fixture.p2s, "late packet recreated stopped parser state");
    twfRequire(lineIsAlive(fixture.packet_line), "normal stream Finish and Stop must preserve the packet line");
    twfRequire(strcmp(fixture.trace.seq, "P") == 0, "shutdown emitted callbacks after the old stream finished");

    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void caseFailedCarrierReplaced(void)
{
    twfSetCase("a failed carrier leaves its packet line and replacement eligible");
    tosResetProcessApi(true);
    packetstostream_fixture_t fixture;
    flowFixtureSetup(&fixture, false);
    line_t *failed = fixture.stream_line;
    lineRef(failed);
    tunnelHoldPressure(fixture.next, failed, true);
    tunnelFailLine(fixture.next, failed);
    twfRequire(! lineIsAlive(failed) && ! fixture.trace.next_finish && lineIsAlive(fixture.packet_line),
               "Abort called Finish or retired the shared packet line");
    tosPumpWorker(&fixture.env, 0);
    twfRequire(fixture.stream_line != failed && lineCanStartWork(fixture.stream_line, fixture.p2s) &&
                   strcmp(fixture.trace.seq, "uIr") == 0,
               "carrier failure did not leave one unpaused replacement");
    twfReleaseObservedLine(failed);
    fixtureTeardown(&fixture);
    tosRequireNoProcessApiCall();
}

static void wrongLineFinishBody(void *argument)
{
    packetstostream_fixture_t fixture;
    fixtureSetup(&fixture, true);
    if (argument == NULL)
    {
        tunnelPrevDownstreamFinish(fixture.next, fixture.packet_line);
        return;
    }
    line_t *wrong_line = lineCreateForTunnel(fixture.p2s, 0);
    tunnelNextUpstreamInit(fixture.p2s, wrong_line);
    tunnelCloseFrom(fixture.next, wrong_line);
}

static void caseDownstreamFinishRejectsWrongLine(void)
{
    twfSetCase("packetstostream downstream Finish requires the attached output stream");
    tosResetProcessApi(true);
    bool unrelated_normal = true;
    tosRequireChildExit("Finish on the packet line", wrongLineFinishBody, NULL, kTosChildDirectAbort);
    tosRequireChildExit("Finish on another normal line", wrongLineFinishBody, &unrelated_normal, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Packet-line state must be drained by the exact owning worker
// ---------------------------------------------------------------------------

static void casePacketWorkerStopSettlesOwnerState(void)
{
    enum
    {
        kWorkerCount = 2
    };

    twfSetCase("packetstostream packet worker Stop settles worker-affine state");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, kWorkerCount, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the packet worker-stop PacketsToStream fixture");

    tunnel_chain_t *chain           = twfChainCreateForWorkers(&p2s, 1, true, kWorkerCount);
    const uint32_t  recycles_before = twfRecycleCount();
    for (wid_t wid = 0; wid < kWorkerCount; ++wid)
    {
        line_t *line = tunnelchainGetWorkerPacketLine(chain, wid);

        const wid_t               previous_wid = tosSetCurrentWorker(wid);
        packetstostream_lstate_t *ls           = lineGetState(line, p2s);
        /* A partially published datagram is the only input storage
         * private to this packet owner. TCP tails belong to normal lines. */
        sbuf_t *retained = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufSetLength(retained, 1);
        ls->record = retained;

        packetstostreamTunnelOnWorkerStop(p2s, wid, wwLifecycleProcessShutdown());

        twfRequireLineStateZeroed(line, p2s, "packet worker Stop left PacketsToStream state behind");
        twfRequire(lineIsAlive(line), "packet worker Stop destroyed the chain-owned packet line");
        discard tosSetCurrentWorker(previous_wid);
    }

    twfRequireEqualU32(
        twfRecycleCount() - recycles_before, kWorkerCount, "packet worker Stop did not recycle every retained buffer");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    /* onDestroy runs after owner-worker drains and must not revisit their pools. */
    packetstostreamTunnelDestroy(p2s, wwLifecycleProcessShutdown());
    tunnelchainDestroy(chain);
    tosWorkerEnvTeardown(&env);
}

static void residualPacketStateDestroyBody(void *argument)
{
    discard argument;

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the residual PacketsToStream fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the residual PacketsToStream chain");
    line_t *packet_lines[1]     = {twfLineCreate(p2s->lstate_size)};
    chain->workers_count        = 1;
    chain->finalized            = true;
    chain->contains_packet_node = true;
    chain->packet_lines         = packet_lines;
    p2s->chain                  = chain;

    packetstostream_lstate_t *ls = lineGetState(packet_lines[0], p2s);
    ls->record                   = bufferpoolGetSmallBuffer(lineGetBufferPool(packet_lines[0]));

    packetstostreamTunnelDestroy(p2s, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsUndrainedFinalizedPacketState(void)
{
    twfSetCase("packetstostream Destroy rejects undrained finalized packet state");
    tosResetProcessApi(true);
    tosRequireChildExit("the undrained packet state", residualPacketStateDestroyBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void missingPacketArrayDestroyBody(void *argument)
{
    discard argument;

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the missing-array PacketsToStream fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the missing-array PacketsToStream chain");
    chain->workers_count        = 1;
    chain->finalized            = true;
    chain->contains_packet_node = true;
    p2s->chain                  = chain;

    packetstostreamTunnelDestroy(p2s, wwLifecycleProcessShutdown());
}

static void wrongOwnerPacketLineDestroyBody(void *argument)
{
    discard argument;

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the wrong-owner PacketsToStream fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the wrong-owner PacketsToStream chain");
    line_t *packet_lines[1]     = {twfLineCreate(p2s->lstate_size)};
    packet_lines[0]->wid        = 1;
    chain->workers_count        = 1;
    chain->finalized            = true;
    chain->contains_packet_node = true;
    chain->packet_lines         = packet_lines;
    p2s->chain                  = chain;

    packetstostreamTunnelDestroy(p2s, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsFinalizedChainWithoutPacketLines(void)
{
    twfSetCase("packetstostream Destroy rejects a finalized chain without packet lines");
    tosResetProcessApi(true);
    tosRequireChildExit("the missing packet-line array", missingPacketArrayDestroyBody, NULL, kTosChildDirectAbort);
    tosRequireChildExit("a wrong-owner packet-line slot", wrongOwnerPacketLineDestroyBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void outOfRangeWorkerStopBody(void *argument)
{
    discard argument;

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the out-of-range PacketsToStream fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the out-of-range PacketsToStream chain");
    line_t *packet_lines[1]     = {twfLineCreate(p2s->lstate_size)};
    chain->workers_count        = 1;
    chain->finalized            = true;
    chain->contains_packet_node = true;
    chain->packet_lines         = packet_lines;
    p2s->chain                  = chain;

    discard tosSetCurrentWorker(1);
    packetstostreamTunnelOnWorkerStop(p2s, 1, wwLifecycleProcessShutdown());
}

static void caseWorkerStopRejectsFinalizedOutOfRangeWorker(void)
{
    twfSetCase("packetstostream worker Stop rejects an out-of-range finalized worker");
    tosResetProcessApi(true);
    tosRequireChildExit("the out-of-range packet-line worker", outOfRangeWorkerStopBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void streamOnlyFinalizedPacketGeometryBody(void *argument)
{
    const bool destroy = argument != NULL;

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the stream-only geometry PacketsToStream fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the stream-only geometry PacketsToStream chain");
    line_t *packet_lines[1] = {twfLineCreate(p2s->lstate_size)};
    chain->workers_count    = 1;
    chain->finalized        = true;
    /* A non-NULL slot cannot coexist with a finalized stream-only chain. */
    chain->packet_lines = packet_lines;
    p2s->chain          = chain;

    if (destroy)
    {
        tosWorkerEnvTeardown(&env);
        packetstostreamTunnelDestroy(p2s, wwLifecycleProcessShutdown());
        return;
    }

    packetstostreamTunnelOnWorkerStop(p2s, 0, wwLifecycleProcessShutdown());
}

static void caseFinalizedStreamOnlyPacketGeometryAborts(void)
{
    twfSetCase("packetstostream finalized stream-only packet geometry aborts");
    tosResetProcessApi(true);
    tosRequireChildExit("stream-only packet geometry at worker Stop",
                        streamOnlyFinalizedPacketGeometryBody,
                        NULL,
                        kTosChildDirectAbort);
    tosRequireChildExit("stream-only packet geometry at Destroy",
                        streamOnlyFinalizedPacketGeometryBody,
                        (void *) "destroy",
                        kTosChildDirectAbort);
    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Category B: the worker-0 handoff is refused
// ---------------------------------------------------------------------------

static void refusedHandoffBody(void *argument)
{
    discard argument;

    packetstostream_fixture_t fixture;
    fixtureSetup(&fixture, true);

    g_timer_fails = true;
    packetstostreamHeartbeatTimerCallback(fixture.heartbeat_timer);
}

static void caseRefusedHandoffAborts(void)
{
    twfSetCase("packetstostream timeout timer failure with a refused handoff");

    tosResetProcessApi(false);
    tosRequireChildExit("the refused-handoff timer failure", refusedHandoffBody, NULL, kTosChildFallbackAbort);

    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Category B: the per-worker heartbeat timer cannot be created
// ---------------------------------------------------------------------------

// File scope: the published GSTATE shortcuts point into this environment, so it
// must outlive the case that pumps worker 0.
static tos_worker_env_t g_env;

static void caseHeartbeatTimerStartFailure(void)
{
    twfSetCase("packetstostream heartbeat timer failure");
    tosResetProcessApi(true);

    tosWorkerEnvSetup(&g_env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *p2s = tunnelCreate(NULL, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    twfRequire(p2s != NULL, "failed to create the PacketsToStream tunnel");

    wtimer_t                 *worker_timer_slots[1] = {NULL};
    packetstostream_tstate_t *ts                    = tunnelGetState(p2s);
    ts->sensitive_mode                              = true;
    ts->interval_ms                                 = kTestIntervalMs;
    ts->tolerance_ms                                = kTestToleranceMs;
    ts->worker_timers                               = worker_timer_slots;

    // onStart only enqueues the per-worker task; nothing has run yet.
    packetstostreamTunnelOnStart(p2s);
    tosRequireNoProcessApiCall();

    g_timer_fails = true;
    tosPumpWorker(&g_env, 0);
    g_timer_fails = false;

    tosRequireAcceptedRequest(1);
    twfRequire(worker_timer_slots[0] == NULL, "the failing worker must leave its own slot NULL");

    tosWorkerEnvTeardown(&g_env);
}

int main(void)
{
    if (getenv("WATERWALL_TSAN_POSITIVE_ONLY") != NULL)
    {
        caseDueTimeoutTimerRearmAfterStopRequest();
        puts("packetstostream_orderly_shutdown_test: TSAN-positive case passed");
        return 0;
    }

    caseInitReplyKeepsChecksumRequestOnItsPacket();
    caseDroppedPacketConsumesChecksumRequest();
    caseReplacementReleasesPacketSource();
    caseLazyReplacementPreservesOutputOrder();
    caseEstOnPacketLineBlocksReplacement();
    casePauseAfterQueuedInit();
    caseReleaseAfterParkedPacket();
    caseCarrierReholdsBeforePacketRelease();
    caseCarrierPressure(false);
    caseCarrierPressure(true);
    caseInitialIdleAndBacklog();
    caseQueuedInitAfterBacklog();
    caseReplacementCallbacksMayClose();
    caseHealthyPingArmsTheTimer();
    caseTimelyPongAfterStaleCache();
    caseDeadlineRetiresStream(false);
    caseDeadlineRetiresStream(true);
    casePongWakeAtCarrierDeadline();
    caseSecondPingSupersedesPendingWake();
    caseHeartbeatFeedback();
    caseTimeoutTimerFailure();
    caseTimeoutTimerReuseAfterStopRequest();
    caseDueTimeoutTimerRearmAfterStopRequest();
    caseRecreationOrdersQueuedPackets();
    casePausedRecreationAfterRefusedPost(false);
    casePausedRecreationAfterRefusedPost(true);
    caseWorkerStopClosesOwnedOutputLine();
    caseAdmittedStopWake();
    caseShutdownRefusesReplacement();
    caseFailedCarrierReplaced();
    caseDownstreamFinishRejectsWrongLine();
    casePacketWorkerStopSettlesOwnerState();
    caseDestroyRejectsUndrainedFinalizedPacketState();
    caseDestroyRejectsFinalizedChainWithoutPacketLines();
    caseWorkerStopRejectsFinalizedOutOfRangeWorker();
    caseFinalizedStreamOnlyPacketGeometryAborts();
    caseRefusedHandoffAborts();
    caseHeartbeatTimerStartFailure();

    printf("packetstostream_orderly_shutdown_test: all cases passed\n");
    return 0;
}
