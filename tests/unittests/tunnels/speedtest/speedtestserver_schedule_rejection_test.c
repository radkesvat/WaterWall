/*
 * Covers: SpeedTestServer scheduling, fragmented splice input and optional payload verification;
 * define this suite.
 * Cases: schedule refusals, mixed ordinary/pipe fragments, coalesced frames, UDP verification modes,
 * malformed lengths, source Finish during ERROR, report expiry after deferred Finish on upload END
 * and trailing TCP input while the final download REPORT awaits feedback.
 * CTest: waterwall.speedtestserver_schedule_rejection_unit
 */
/* A rejected Send admission must stop Hello handling before Report scheduling. */

#include "SpeedTestServer/interface.h"
#include "SpeedTestServer/structure.h"
#include "fixtures/payload_gate.h"
#include "tunnel_progress.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "tcp_receive_cases.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

enum
{
    kSpeedServerTestBufferSize = 4096,
    kSpeedServerTestPayloadSize = 256,
    kSpeedServerTestFrameSize   = kSpeedTestServerFrameHeaderSize + kSpeedServerTestPayloadSize,
    kLargeDownloadTail          = 123,
};

typedef enum download_peer_e
{
    kPeerClosesOnEnd,
    kPeerClosesOnReport,
    kPeerAbortsOnReport,
    kPeerClosesOnEndBeforeYield,
    kPeerClosesOnReportBeforeYield,
    kPeerClosesBeforeUpload,
    kPeerSendsUploadEnd,
    kPeerPausesAfterUploadEnd,
    kPeerSendsUploadEndWithHeader,
    kPeerQueuesHeaderAfterUploadEnd,
    kPeerQueuesHeaderAcrossYield
} download_peer_t;

typedef struct speedtestserver_fixture_s
{
    twf_worker_env_t env;
    tunnel_t        *relay;
    twf_trace_t      trace;
    tunnel_t        *prev;
    node_t           node;
    tunnel_t        *speed;
    line_t          *line;
    download_peer_t  peer;
    uint32_t         ends;
    uint32_t         download_reports;
    uint32_t         upload_reports;
    uint32_t         errors;
    uint32_t         feedback;
} speedtestserver_fixture_t;

static speedtestserver_fixture_t *g_fixture;
static bool                       g_refuse_next_line_task;
static bool                       g_refuse_next_delayed_task;
static bool                       g_forbid_delayed_task;
static unsigned int               g_delayed_task_submissions;
static uint32_t                   g_last_delay_ms;

line_task_submit_result_e __real_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __real_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    if (! g_refuse_next_line_task)
    {
        return __real_lineScheduleTask(line, task, t, on_cancel);
    }

    g_refuse_next_line_task = false;
    lineRef(line);
    if (on_cancel != NULL)
    {
        on_cancel(t, line, kLineTaskCancelEnqueueFailure);
    }
    lineUnref(line);
    return kLineTaskSubmitRejectedSettled;
}

line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel)
{
    g_delayed_task_submissions += 1U;
    g_last_delay_ms = delay_ms;
    if (g_refuse_next_delayed_task)
    {
        g_refuse_next_delayed_task = false;
        lineRef(line);
        if (on_cancel != NULL)
        {
            on_cancel(t, line, kLineTaskCancelAdmissionClosed);
        }
        lineUnref(line);
        return kLineTaskSubmitRejectedSettled;
    }

    twfRequire(! g_forbid_delayed_task, "SpeedTestServer scheduled Report after Send refusal closed the line");
    return __real_lineScheduleDelayedTask(line, task, delay_ms, t, on_cancel);
}

static void ownerFinish(tunnel_t *prev, line_t *line)
{
    speedtestserver_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL && prev == fixture->prev && line == fixture->line,
               "SpeedTestServer finished an unexpected borrowed line");
    ++fixture->trace.prev_finish;
    twfRecord(&fixture->trace, 'f');
}

static void fixtureSetupPath(speedtestserver_fixture_t *fixture, twf_trace_t *relay, bool udp)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kSpeedServerTestBufferSize, kSpeedTestServerFrameHeaderSize);

    fixture->prev                    = twfCreatePrevTunnel(&fixture->trace);
    fixture->node                    = nodeSpeedTestServerGet();
    fixture->node.name               = (char *) "speed";
    fixture->node.node_settings_json = cJSON_Parse("{\"quiet\":true}");
    twfRequire(fixture->node.node_settings_json != NULL, "invalid SpeedTestServer fixture settings");
    fixture->speed = speedtestserverTunnelCreate(&fixture->node);
    twfRequire(fixture->speed != NULL, "failed to create SpeedTestServer fixture tunnel");
    twfRequireEqualU32(fixture->node.required_padding_left, 48, "SpeedTestServer needs one DATA header");
    if (relay != NULL)
    {
        fixture->relay             = twfCreatePrevTunnel(relay);
        fixture->relay->fnEstD     = tunnelDefaultDownstreamEst;
        fixture->relay->fnPayloadD = tunnelDefaultDownstreamPayload;
        tunnelBind(fixture->prev, fixture->relay);
        tunnelBind(fixture->relay, fixture->speed);
        twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->relay, fixture->speed}, 3, false);
    }
    else
    {
        tunnelBind(fixture->prev, fixture->speed);
        twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->speed}, 2, false);
    }
    fixture->prev->fnFinishD = ownerFinish;

    g_fixture     = fixture;
    fixture->line = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
}

static void fixtureSetup(speedtestserver_fixture_t *fixture)
{
    fixtureSetupPath(fixture, NULL, false);
}

static sbuf_t *makeHello(speedtestserver_fixture_t *fixture, uint16_t direction)
{
    const uint32_t frame_size = kSpeedTestServerFrameHeaderSize + kSpeedTestServerHelloSize;
    sbuf_t        *buf        = bufferpoolGetSmallBuffer(fixture->env.pool);
    twfRequire(sbufGetWritableCapacity(buf) >= frame_size, "SpeedTestServer Hello exceeded test buffer");
    sbufSetLength(buf, frame_size);

    uint8_t *frame = sbufGetMutablePtr(buf);
    speedtestserverWriteHeader(frame,
                               kSpeedTestServerFrameHello,
                               direction | ((direction & kSpeedTestServerFlagUdp) ? 0 : kSpeedTestServerFlagTcp),
                               7,
                               kSpeedTestServerHelloSize,
                               0,
                               0,
                               0,
                               0);

    uint8_t *hello = frame + kSpeedTestServerFrameHeaderSize;
    PUT_BE32(hello + 0, 1000);
    PUT_BE32(hello + 4, 0);
    PUT_BE32(hello + 8, 1000);
    PUT_BE32(hello + 12, 256);
    PUT_BE64(hello + 16, 0);
    PUT_BE32(hello + 24, 1);
    PUT_BE32(hello + 28, 7);
    return buf;
}

static void fixtureTeardownAfterClose(speedtestserver_fixture_t *fixture)
{
    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->prev->chain);
    if (fixture->relay != NULL)
        tunnelDestroy(fixture->relay);
    speedtestserverTunnelDestroy(fixture->speed, wwLifecycleProcessShutdown());
    cJSON_Delete(fixture->node.node_settings_json);
    memoryFree(fixture->node.type);
    tunnelDestroy(fixture->prev);
    g_fixture = NULL;
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseHelloTransportMismatch(bool udp)
{
    twfSetCase("SpeedTestServer rejects HELLO for another transport");
    speedtestserver_fixture_t fixture;
    fixtureSetupPath(&fixture, NULL, udp);
    const uint16_t flags = kSpeedTestServerFlagDownload | (udp ? kSpeedTestServerFlagTcp : kSpeedTestServerFlagUdp);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeHello(&fixture, flags));
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_payload == 1 && fixture.trace.prev_finish == 1,
               "HELLO changed transport or did not close with one error");
    twfRequire(twfLineRefCount(fixture.line) == 1, "mismatched HELLO armed a sender");
    twfRequireNoLeakedBuffers();
    fixtureTeardownAfterClose(&fixture);
}

static void caseHelloStopsAfterSendAdmissionClosesLine(void)
{
    twfSetCase("SpeedTestServer Hello stops after Send admission closes the line");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);

    g_refuse_next_line_task = true;
    g_forbid_delayed_task   = true;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeHello(&fixture, kSpeedTestServerFlagDownload));
    g_forbid_delayed_task = false;

    twfRequire(! lineIsAlive(fixture.line), "Send refusal did not close the borrowed server line");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "Send refusal left SpeedTestServer line state alive");
    twfRequireEqualU32(fixture.trace.prev_payload, 2, "Hello refusal did not emit exactly ACK plus Error");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "Hello refusal did not emit one downstream Finish");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "Hello refusal leaked a physical line reference");
    twfRequireNoLeakedBuffers();

    fixtureTeardownAfterClose(&fixture);
}

static void caseReportRejectionFinishesRealOwner(void)
{
    twfSetCase("SpeedTestServer report rejection finishes the real owner");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);

    speedtestserver_lstate_t *ls = lineGetState(fixture.line, fixture.speed);
    ls->report_interval_ms       = 1000;

    g_delayed_task_submissions = 0;
    g_refuse_next_delayed_task = true;
    twfRequire(! speedtestserverScheduleReport(fixture.speed, fixture.line, ls),
               "refused report scheduling allowed parsing to continue");

    twfRequire(! lineIsAlive(fixture.line), "report refusal left the borrowed speed-test line alive");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "report refusal retained its latch or line state");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "report refusal did not send exactly one Error frame");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "report refusal did not Finish the real owner once");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "report refusal reflected Finish away from the owner");
    twfRequireEqualU32(g_delayed_task_submissions, 1, "report refusal armed a second report");
    twfRequireNoLeakedBuffers();

    fixtureTeardownAfterClose(&fixture);
}

static speedtestserver_lstate_t *fixturePrepareReceiver(speedtestserver_fixture_t *fixture, bool verify, bool udp)
{
    speedtestserver_lstate_t *ls = lineGetState(fixture->line, fixture->speed);
    ls->hello_received           = true;
    ls->upload                   = true;
    ls->receiver_finished        = false;
    ls->payload_size             = kSpeedServerTestPayloadSize;
    ls->stream_id                = 7;
    ls->verify_payload           = verify;
    twfRequire(ls->mode == (udp ? kSpeedTestServerModeUdp : kSpeedTestServerModeTcp), "wrong negotiated input kind");
    return ls;
}

static sbuf_t *makeInputBytes(speedtestserver_fixture_t *fixture, const uint8_t *bytes, uint32_t length, bool pipe_body)
{
    if (pipe_body)
    {
#if WW_HAVE_SPLICE
        sbuf_t *buf = bufferpoolGetSpliceBuffer(fixture->env.pool);
        twfRequire(buf != NULL && length <= kSpeedServerTestBufferSize, "invalid SpeedTestServer pipe fixture");
        twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], bytes, length) == (ssize_t) length,
                   "failed to populate SpeedTestServer pipe fragment");
        buf->capacity = buf->initial_headroom + length;
        sbufSetLength(buf, length);
        return buf;
#else
        twfRequire(false, "pipe fixture requested without splice support");
#endif
    }

    sbuf_t *buf = bufferpoolGetSmallBuffer(fixture->env.pool);
    twfRequire(length <= sbufGetWritableCapacity(buf), "SpeedTestServer ordinary fixture is too large");
    memoryCopy(sbufGetMutablePtr(buf), bytes, length);
    sbufSetLength(buf, length);
    return buf;
}

static void makeDataBytes(uint8_t *bytes, uint64_t sequence, bool udp, bool corrupt)
{
    const uint16_t flags = kSpeedTestServerFlagUpload | (udp ? kSpeedTestServerFlagUdp : kSpeedTestServerFlagTcp);
    speedtestserverWriteHeader(
        bytes, kSpeedTestServerFrameData, flags, 7, kSpeedServerTestPayloadSize, sequence, 0, 0, 0);
    speedtestFillPattern(
        bytes + kSpeedTestServerFrameHeaderSize, kSpeedServerTestPayloadSize, speedtestSeed(7, sequence, false));
    if (corrupt)
    {
        bytes[kSpeedTestServerFrameHeaderSize + 17] ^= 0xFF;
    }
}

static void fixtureCloseReceiver(speedtestserver_fixture_t *fixture)
{
    tunnelCloseFrom(fixture->prev, fixture->line);
    twfRequireLineStateZeroed(fixture->line, fixture->speed, "receive cleanup retained SpeedTestServer state");
}

static master_pool_t *fixtureOpenWorkerMessages(speedtestserver_fixture_t *fixture)
{
    master_pool_t *messages = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(messages);
    GSTATE.masterpool_messages = messages;
    mutexInit(&fixture->env.worker.control_mutex);
    workerMessagesInit(&fixture->env.worker);
    twfRequire(workerMessagesOpenAdmission(&fixture->env.worker), "worker message admission did not open");
    return messages;
}

static void fixtureCloseWorkerMessages(speedtestserver_fixture_t *fixture, master_pool_t *messages)
{
    workerMessagesCloseAdmission(&fixture->env.worker);
    workerMessagesDestroy(&fixture->env.worker);
    mutexDestroy(&fixture->env.worker.control_mutex);
    twfRequireEqualU32(masterpoolGetCheckedOut(messages), 0, "fixture retained a worker message");
    masterpoolMakeEmpty(messages);
    masterpoolDestroy(messages);
    GSTATE.masterpool_messages = NULL;
}

static void caseFragmentedHello(bool splice, bool truncate)
{
    twfSetCase("SpeedTestServer waits for a complete HELLO before admission");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    master_pool_t *messages = fixtureOpenWorkerMessages(&fixture);
    line_t        *line     = fixture.line;
    sbuf_t        *hello    = makeHello(&fixture, kSpeedTestServerFlagUpload);
    const uint32_t first    = kSpeedTestServerFrameHeaderSize + (truncate ? 0 : kSpeedTestServerHelloSize - 1);
    sbuf_t        *prefix   = makeInputBytes(&fixture, sbufGetRawPtr(hello), first, splice);
    sbufShiftRight(hello, first);
    tunnelNextUpstreamPayload(fixture.prev, line, prefix);
    requireIncompleteControl(fixture.speed, line, true, first);
    const speedtestserver_lstate_t *ls = lineGetState(line, fixture.speed);
    twfRequire(! ls->hello_received && ! ls->report_scheduled && ! fixture.trace.prev_payload,
               "partial HELLO started a test or sent a reply");
    if (truncate)
        lineReuseBuffer(line, hello);
    else
    {
        tunnelNextUpstreamPayload(fixture.prev, line, hello);
        twfRequire(lineIsAlive(line) && ls->hello_received && ls->stream_id == 7 && ls->report_scheduled &&
                       fixture.trace.prev_payload == 1 && ! lineInputCost(line, true).charge,
                   "split HELLO lost its stream id, repeated the ACK or retained its input");
    }
    workerMessagesCleanupPending(&fixture.env.worker);
    fixtureCloseReceiver(&fixture);
    twfRequire(! lineIsAlive(line) && line->aborting == truncate && ! fixture.trace.prev_finish &&
                   ! lineInputCost(line, true).charge,
               "split HELLO left input charged or misclassified EOF");
    twfRequireNoLeakedBuffers();
    fixtureCloseWorkerMessages(&fixture, messages);
    fixtureTeardownAfterClose(&fixture);
}

static input_result_t finishOnError(tunnel_t *intermediary, line_t *line, input_t *input)
{
    sbuf_t                 *buf = inputTake(input);
    speedtestserver_frame_t error;
    twfRequire(speedtestserverReadHeader(sbufGetRawPtr(buf), sbufGetLength(buf), &error) &&
                   error.type == kSpeedTestServerFrameError,
               "expected a speed-test ERROR frame");
    twfRecordPrevPayload(intermediary, line, buf);
    tunnelCloseFrom(intermediary, line);
    return kInputReady;
}

static void caseSourceFinishesDuringError(void)
{
    twfSetCase("SpeedTestServer source closes on ERROR before its queued Finish");
    speedtestserver_fixture_t fixture;
    twf_trace_t               source = {0};
    fixtureSetupPath(&fixture, &source, false);
    fixture.relay->fnPayloadD = finishOnError;

    uint8_t invalid_header[kSpeedTestServerFrameHeaderSize] = {0};
    tunnelNextUpstreamPayload(
        fixture.prev, fixture.line, makeInputBytes(&fixture, invalid_header, sizeof(invalid_header), false));
    twfRequireEqualU32(source.prev_payload, 1, "invalid header did not send exactly one ERROR");
    twfRequireEqualU32(source.prev_finish, 0, "ERROR reflected Finish toward the source that finished it");
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_finish == 1,
               "ERROR did not reach the owner exactly once");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "source Finish during ERROR retained server state");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "ERROR retained a line reference");
    twfRequireNoLeakedBuffers();

    fixtureTeardownAfterClose(&fixture);
}

static input_result_t queueEventsBeforeEnd(tunnel_t *relay, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    for (unsigned i = 2; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(relay, line);
    return kInputReady;
}

static void caseEndStopsParsingBeforeOwnerFinish(bool pipe_body)
{
    twfSetCase(pipe_body ? "SpeedTestServer stops parsing splice END before deferred owner Finish"
                         : "SpeedTestServer stops parsing ordinary END before deferred owner Finish");
    speedtestserver_fixture_t fixture;
    twf_trace_t deferred_trace = {0};
    fixtureSetupPath(&fixture, &deferred_trace, false);
    master_pool_t *messages = fixtureOpenWorkerMessages(&fixture);

    g_delayed_task_submissions = 0;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeHello(&fixture, kSpeedTestServerFlagUpload));
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "upload HELLO did not send an ACK");
    twfRequireEqualU32(g_delayed_task_submissions, 1, "HELLO did not schedule exactly one report");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loop), 1, "HELLO did not arm the report timer");
    /* Make the report due before the first close adds the worker's
     * deadline timer. Pump both the report and Finish on the next turn. */
    TIMER_ENTRY(fixture.env.loop->timers.root)->next_timeout = 0;
    uint8_t report_bytes[kSpeedTestServerFrameHeaderSize + kSpeedTestServerReportSize];
    fixture.trace.capture          = report_bytes;
    fixture.trace.capture_capacity = sizeof(report_bytes);
    fixture.relay->fnPayloadU      = queueEventsBeforeEnd;
    uint8_t end[kSpeedTestServerFrameHeaderSize];
    speedtestserverWriteHeader(
        end, kSpeedTestServerFrameEnd, kSpeedTestServerFlagUpload | kSpeedTestServerFlagTcp, 7, 0, 0, 0, 0, 0);

    // Submit END behind the queued events in the same outer operation.
    // END and REPORT take the last two deliveries. Finish waits for the next turn.
    wloopEnterOperation();
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.line)));
    fixture.relay->fnPayloadU = tunnelDefaultUpstreamPayload;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, end, sizeof(end), pipe_body));
    twfRequire(lineRunnableEventCount(fixture.line) == kTunnelDispatchQuantum - 1, "END did not queue behind Est");
    wloopLeaveOperation(fixture.env.loop);

    twfRequire(lineIsAlive(fixture.line), "deferred Finish reached the owner before the parser returned");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "END retained SpeedTestServer receive state");
    twfRequire(deferred_trace.prev_finish == 0 && lineRunnableEventCount(fixture.line) == 1,
               "END did not defer exactly one downstream Finish");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "END bypassed deferred Finish and notified the owner");
    twfRequireEqualU32(fixture.trace.prev_payload, 2, "HELLO and END did not emit exactly one ACK and final Report");
    twfRequireEqualU32(fixture.trace.capture_len, sizeof(report_bytes), "END emitted an incomplete Report");
    speedtestserver_frame_t report;
    twfRequire(speedtestserverReadHeader(report_bytes, sizeof(report_bytes), &report) &&
                   report.type == kSpeedTestServerFrameReport && report.stream_id == 7 &&
                   report.payload_len == kSpeedTestServerReportSize,
               "END did not complete through a valid Report");
    speedtestserver_tstate_t *state = tunnelGetState(fixture.speed);
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_streams), 1, "END did not complete exactly one stream");
    discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequireEqualU32(g_delayed_task_submissions, 1, "report callback rearmed after server teardown");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loop), 0, "expired report left a live timer");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "expired report modified retired server state");
    twfRequireEqualU32(deferred_trace.prev_finish, 1, "expired report emitted another Finish");
    twfRequireNoLeakedBuffers();

    twfRequire(! lineIsAlive(fixture.line), "deferred Finish did not destroy the owned line");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "deferred Finish did not notify the owner exactly once");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "deferred Finish leaked the owner reference");
    fixtureCloseWorkerMessages(&fixture, messages);
    fixtureTeardownAfterClose(&fixture);
}

static input_result_t countFeedback(tunnel_t *speed, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    ++g_fixture->feedback;
    twfRequire(! lineTunnelIsAttached(line, g_fixture->prev) && lineCanStartWork(line, speed),
               "peer retirement did not precede the queued Finish");
    if (g_fixture->feedback == kTunnelDispatchQuantum)
        twfRequireEqualU32(lineRunnableEventCount(line), 1, "peer Finish must cross the dispatch yield");
    return kInputReady;
}

static void closeBeforeYield(tunnel_t *owner, line_t *line)
{
    /* Sealing withdraws pending pressure. Use ordered fixture payloads
     * so the Finish still crosses a complete dispatch turn. */
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelNextUpstreamPayload(owner, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    tunnelCloseFrom(owner, line);
}

static bool peerSendsUploadEnd(download_peer_t peer)
{
    return peer == kPeerSendsUploadEnd || peer == kPeerPausesAfterUploadEnd || peer == kPeerSendsUploadEndWithHeader ||
           peer == kPeerQueuesHeaderAfterUploadEnd || peer == kPeerQueuesHeaderAcrossYield;
}

static input_result_t receiveDownloadFinal(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t                    *buf     = inputTake(input);
    speedtestserver_fixture_t *fixture = g_fixture;
    speedtestserver_frame_t    frame;
    twfRequire(speedtestserverReadHeader(sbufGetRawPtr(buf), sbufGetLength(buf), &frame) && frame.stream_id == 7 &&
                   sbufGetLength(buf) == kSpeedTestServerFrameHeaderSize + frame.payload_len,
               "incomplete download frame");
    twfRecordPrevPayload(owner, line, buf);
    if (frame.type == kSpeedTestServerFrameError)
    {
        ++fixture->errors;
        return kInputReady;
    }
    if (frame.type == kSpeedTestServerFrameEnd)
    {
        ++fixture->ends;
        if (fixture->peer == kPeerClosesOnEnd)
            tunnelCloseFrom(owner, line);
        else if (fixture->peer == kPeerClosesOnEndBeforeYield &&
                 fixture->ends == ((frame.flags & kSpeedTestServerFlagUdp) ? kSpeedTestServerUdpFinalRepeats : 1))
            closeBeforeYield(owner, line);
        return kInputReady;
    }
    twfRequire(frame.type == kSpeedTestServerFrameReport && frame.payload_len == kSpeedTestServerReportSize &&
                   fixture->ends > 0,
               "expected a final REPORT after END");
    if (frame.flags & kSpeedTestServerFlagUpload)
    {
        ++fixture->upload_reports;
        return kInputReady;
    }
    ++fixture->download_reports;
    if (fixture->peer == kPeerAbortsOnReport)
    {
        tunnelFailLine(owner, line);
        return kInputReady;
    }
    if (fixture->peer == kPeerClosesOnReportBeforeYield)
    {
        closeBeforeYield(owner, line);
        return kInputReady;
    }
    if (! peerSendsUploadEnd(fixture->peer))
    {
        tunnelCloseFrom(owner, line);
        return kInputReady;
    }
    if (fixture->download_reports != 1)
        return kInputReady;

    // Reply to the first REPORT while the sender still owns the final burst.
    const uint16_t mode = (frame.flags & kSpeedTestServerFlagUdp) ? kSpeedTestServerFlagUdp : kSpeedTestServerFlagTcp;
    uint8_t        end[2 * kSpeedTestServerFrameHeaderSize] = {0};
    speedtestserverWriteHeader(end, kSpeedTestServerFrameEnd, kSpeedTestServerFlagUpload | mode, 7, 0, 0, 0, 0, 0);
    if (fixture->peer == kPeerQueuesHeaderAcrossYield)
    {
        // END takes the last delivery in this turn. The invalid header waits for the next turn.
        for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
            tunnelDownstreamEst(owner, line);
    }
    const uint32_t header_size = kSpeedTestServerFrameHeaderSize;
    const uint32_t length      = fixture->peer == kPeerSendsUploadEndWithHeader ? sizeof(end) : header_size;
    tunnelNextUpstreamPayload(owner, line, makeInputBytes(fixture, end, length, false));
    if (fixture->peer == kPeerQueuesHeaderAfterUploadEnd || fixture->peer == kPeerQueuesHeaderAcrossYield)
        tunnelNextUpstreamPayload(owner, line, makeInputBytes(fixture, end + header_size, header_size, false));
    else if (fixture->peer == kPeerPausesAfterUploadEnd)
        tunnelHoldPressure(owner, line, false);
    return kInputReady;
}

static void caseDownloadFinish(bool udp, download_peer_t peer)
{
    if (peer == kPeerSendsUploadEndWithHeader)
        twfSetCase("SpeedTestServer rejects a header coalesced with the final upload END");
    else if (peer == kPeerQueuesHeaderAfterUploadEnd)
        twfSetCase("SpeedTestServer rejects a header queued after the final upload END");
    else if (peer == kPeerQueuesHeaderAcrossYield)
        twfSetCase("SpeedTestServer rejects a header after the final upload END across a yield");
    else
        twfSetCase("SpeedTestServer final download REPORT and peer Finish settle exactly once");
    speedtestserver_fixture_t fixture;
    fixtureSetupPath(&fixture, NULL, udp);
    master_pool_t *messages = fixtureOpenWorkerMessages(&fixture);
    fixture.peer            = peer;
    uint16_t flags          = kSpeedTestServerFlagDownload;
    if (udp)
        flags |= kSpeedTestServerFlagUdp;
    const bool local_close = peerSendsUploadEnd(peer);
    if (peer == kPeerClosesBeforeUpload || local_close)
        flags |= kSpeedTestServerFlagUpload;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeHello(&fixture, flags));
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "download HELLO did not send one ACK");
    fixture.prev->fnPayloadD = receiveDownloadFinal;
    if (! local_close)
        fixture.speed->fnPayloadU = countFeedback;

    // Run the real sender at the end of its interval without generating a workload.
    speedtestserver_lstate_t *ls = lineGetState(fixture.line, fixture.speed);
    twfRequire(ls->send_scheduled && ls->report_scheduled, "HELLO did not schedule send and report");
    ls->measure_end_ms = 0;
    ls->sender.bytes   = 256;
    ls->sender.packets = ls->next_send_sequence = 1;
    for (unsigned i = 0; i < 10 && lineIsAlive(fixture.line); ++i)
    {
        twfRequire(wloopProcessEvents(fixture.env.loop, 10) >= 0, "could not run the download sender");
        if (i == 0 && peer == kPeerQueuesHeaderAcrossYield)
            twfRequire(lineIsAlive(fixture.line) && ls->receiver_finished && ls->download_report_sent &&
                           ! ls->upload_report_sent && ls->send_scheduled &&
                           tunnelNotifyPending(fixture.speed, fixture.line, false, kNotifyDelivery),
                       "server reported success before queued input crossed the yield");
    }
    twfRequire(! lineIsAlive(fixture.line), "download did not settle");
    const bool valid_upload = peer == kPeerSendsUploadEnd || peer == kPeerPausesAfterUploadEnd;
    const bool invalid      = local_close && ! valid_upload;
    const bool complete     = valid_upload || peer == kPeerClosesOnReport || peer == kPeerClosesOnReportBeforeYield;
    const bool delayed     = peer == kPeerClosesOnEndBeforeYield || peer == kPeerClosesOnReportBeforeYield;
    unsigned   repeats     = udp ? kSpeedTestServerUdpFinalRepeats : 1;
    twfRequireEqualU32(fixture.feedback, delayed ? kTunnelDispatchQuantum : 0, "missing feedback before Finish");
    twfRequireEqualU32(fixture.ends, repeats, "download END count changed");
    twfRequireEqualU32(fixture.download_reports,
                       local_close ? repeats : peer != kPeerClosesOnEnd && peer != kPeerClosesOnEndBeforeYield,
                       "unexpected download REPORT count");
    twfRequireEqualU32(fixture.errors, invalid, "unexpected ERROR count");
    twfRequireEqualU32(fixture.upload_reports, valid_upload ? repeats : 0, "unexpected upload REPORT count");
    twfRequireEqualU32(fixture.trace.prev_finish, local_close, "unexpected or reflected Finish");
    speedtestserver_tstate_t *state = tunnelGetState(fixture.speed);
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_streams),
                       complete,
                       "server lost or double-counted the final download REPORT");
    twfRequire(state->aggregate_sender.bytes == (complete || invalid ? 256U : 0U) &&
                   state->aggregate_sender.packets == (complete || invalid ? 1U : 0U),
               "download completion lost or duplicated its statistics");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "download retained server state");
    workerMessagesCleanupPending(&fixture.env.worker);
    twfRequireNoLeakedBuffers();
    fixtureCloseWorkerMessages(&fixture, messages);
    fixtureTeardownAfterClose(&fixture);
}

static input_result_t fillBeforeUploadEnd(tunnel_t *relay, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(relay, line);
    tunnelNextUpstreamPayload(relay, line, buf);
    return kInputReady;
}

static void caseUploadReportAfterBacklog(bool cancel)
{
    twfSetCase("SpeedTestServer counts an admitted REPORT once even across canceled UDP copies");
    speedtestserver_fixture_t fixture;
    twf_trace_t               relay = {0};
    fixtureSetupPath(&fixture, &relay, true);
    master_pool_t *messages = fixtureOpenWorkerMessages(&fixture);
    const uint16_t flags    = kSpeedTestServerFlagUpload | kSpeedTestServerFlagUdp;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeHello(&fixture, flags));
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "upload HELLO did not produce its ACK");
    fixture.relay->fnPayloadU = fillBeforeUploadEnd;
    uint8_t end[kSpeedTestServerFrameHeaderSize];
    speedtestserverWriteHeader(end, kSpeedTestServerFrameEnd, flags, 7, 0, 0, 0, 0, 0);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, end, sizeof(end), false));
    twfRequire(lineRunnableEventCount(fixture.line) == kSpeedTestServerUdpFinalRepeats &&
                   fixture.line->backlog_count == kSpeedTestServerUdpFinalRepeats + 1 &&
                   fixture.trace.prev_payload == 1,
               "REPORT copies and Finish did not wait for the next turn");
    speedtestserver_tstate_t *state = tunnelGetState(fixture.speed);
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_streams), 1, "admitted REPORT was not counted");
    if (cancel)
        tunnelCloseFrom(fixture.prev, fixture.line);
    for (unsigned i = 0; i < 2 && lineRunnableEventCount(fixture.line); ++i)
        twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0, "could not settle queued reports");
    twfRequire(! lineIsAlive(fixture.line) && ! lineRunnableEventCount(fixture.line), "upload did not settle");
    twfRequireEqualU32(fixture.trace.prev_payload,
                       1 + (cancel ? 0 : kSpeedTestServerUdpFinalRepeats),
                       "wrong number of REPORT copies reached the owner");
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_streams), 1, "delivery changed the completion");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "upload retained server state");
    workerMessagesCleanupPending(&fixture.env.worker);
    fixtureCloseWorkerMessages(&fixture, messages);
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "queued REPORT retained a reference");
    twfRequireNoLeakedBuffers();
    fixtureTeardownAfterClose(&fixture);
}

static input_result_t receiveDownloadPiece(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t        *buf    = inputTake(input);
    const uint32_t offset = twfTrace(prev)->capture_len;
    if (offset == 0)
        requireDataPiece(line, buf, kTunnelPayloadHandoffBytes, kSpeedTestServerFrameHeaderSize);
    else if (offset == kSpeedTestServerFrameHeaderSize + kTunnelPayloadHandoffBytes)
        requireDataPiece(line, buf, kLargeDownloadTail, 0);
    twfRecordPrevPayload(prev, line, buf);
    return kInputReady;
}

static void caseLargeDownload(bool interrupt)
{
    twfSetCase("upload END cannot insert a REPORT in the middle of a paused download DATA frame");
    speedtestserver_fixture_t f;
    fixtureSetup(&f);
    master_pool_t *messages = fixtureOpenWorkerMessages(&f);
    sbuf_t        *hello    = makeHello(&f, kSpeedTestServerFlagUpload | kSpeedTestServerFlagDownload);
    const uint32_t size     = kTunnelPayloadHandoffBytes + kLargeDownloadTail;
    PUT_BE32(sbufGetMutablePtr(hello) + kSpeedTestServerFrameHeaderSize + 12, size);
    tunnelNextUpstreamPayload(f.prev, f.line, hello);
    speedtestserver_lstate_t *ls = lineGetState(f.line, f.speed);
    ls->measure_end_ms           = speedtestserverNowMs() + 60000;
    f.trace.capture_capacity     = size + 2 * kSpeedTestServerFrameHeaderSize + kSpeedTestServerReportSize;
    f.trace.capture              = memoryAllocate(f.trace.capture_capacity);
    f.prev->fnPayloadD           = receiveDownloadPiece;
    discard wloopProcessEvents(f.env.loop, 0);
    tunnelHoldPressure(f.prev, f.line, false);
    uint8_t end[kSpeedTestServerFrameHeaderSize];
    speedtestserverWriteHeader(
        end, kSpeedTestServerFrameEnd, kSpeedTestServerFlagUpload | kSpeedTestServerFlagTcp, 7, 0, 0, 0, 0, 0);
    tunnelNextUpstreamPayload(f.prev, f.line, makeInputBytes(&f, end, sizeof(end), false));
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(tunnelConsumerPaused(f.speed, f.line, false) && ls->receiver_finished && ! ls->upload_report_sent &&
                   f.trace.capture_len == kSpeedTestServerFrameHeaderSize + kTunnelPayloadHandoffBytes,
               "pause failed or REPORT interrupted the DATA body");
    if (interrupt)
    {
        const uint8_t extra = 0;
        tunnelNextUpstreamPayload(f.prev, f.line, makeInputBytes(&f, &extra, 1, false));
        speedtestserver_tstate_t *state = tunnelGetState(f.speed);
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.trace.prev_finish &&
                       f.trace.capture_len == kSpeedTestServerFrameHeaderSize + kTunnelPayloadHandoffBytes &&
                       atomicLoadRelaxed(&state->completed_streams) == 0,
                   "upload error ended a partial download with ERROR or orderly Finish");
        memoryFree(f.trace.capture);
        workerMessagesCleanupPending(&f.env.worker);
        fixtureCloseWorkerMessages(&f, messages);
        fixtureTeardownAfterClose(&f);
        return;
    }
    tunnelReleaseInput(f.prev, f.line, false);
    discard                 wloopProcessEvents(f.env.loop, 0);
    speedtestserver_frame_t frame, report;
    const uint32_t          data = kSpeedTestServerFrameHeaderSize + size;
    twfRequire(f.trace.capture_len == f.trace.capture_capacity &&
                   speedtestserverReadHeader(f.trace.capture, data, &frame) &&
                   frame.type == kSpeedTestServerFrameData && frame.payload_len == size &&
                   (frame.flags & kSpeedTestServerFlagDownload) && ! (frame.flags & kSpeedTestServerFlagUpload) &&
                   speedtestserverReadHeader(f.trace.capture + data, f.trace.capture_len - data, &report) &&
                   report.type == kSpeedTestServerFrameReport && (report.flags & kSpeedTestServerFlagUpload) &&
                   ls->upload_report_sent && ls->sender.bytes == size && ls->sender.packets == 1,
               "download suffix or pending REPORT lost its wire position");
    for (uint32_t i = 0; i < size; ++i)
        twfRequire(frame.payload[i] == 0, "unverified DATA piece was not zeroed");
    memoryFree(f.trace.capture);
    f.trace.capture = NULL;
    workerMessagesCleanupPending(&f.env.worker);
    fixtureCloseReceiver(&f);
    fixtureCloseWorkerMessages(&f, messages);
    fixtureTeardownAfterClose(&f);
}

static void caseDataBurst(bool udp, bool blocked)
{
    twfSetCase("SpeedTestServer yields after one TCP DATA frame and keeps UDP bursts");
    speedtestserver_fixture_t f;
    twf_trace_t               relay = {0};
    fixtureSetupPath(&f, blocked ? &relay : NULL, udp);
    master_pool_t *messages = fixtureOpenWorkerMessages(&f);
    uint16_t       flags    = kSpeedTestServerFlagDownload | (udp ? kSpeedTestServerFlagUdp : 0);
    const uint32_t size     = udp && ! blocked ? kSpeedTestServerMaxUdpPayloadSize : kSpeedServerTestPayloadSize;
    sbuf_t        *hello    = makeHello(&f, flags);
    PUT_BE32(sbufGetMutablePtr(hello) + kSpeedTestServerFrameHeaderSize + 12, size);
    tunnelNextUpstreamPayload(f.prev, f.line, hello);
    twfRequireEqualU32(f.trace.prev_payload, 1, "expected one ACK before download");
    speedtestserver_lstate_t *ls = lineGetState(f.line, f.speed);
    ls->measure_end_ms           = speedtestserverNowMs() + 60000;
    twf_payload_gate_t gate      = {0};
    if (blocked)
    {
        // Keep accepting control input in the relay while its sink is held.
        tunnelRequireControlInput(f.relay, f.line, false, true);
        twfParkPayload(&gate, f.prev, f.line, false);
    }
    for (unsigned i = 1; i <= 2; ++i)
    {
        discard wloopProcessEvents(f.env.loop, 0);
        const unsigned frames = i * (udp ? 32U : 1U);
        if (blocked)
            twfRequire(f.trace.prev_payload == 1 && lineQueuedPayloadCount(f.line, false) == frames,
                       "the held sink stalled or duplicated the next bounded download burst");
        else
            twfRequireEqualU32(f.trace.prev_payload, 1 + frames, "unexpected download burst");
    }
    if (blocked)
    {
        twfReleasePayload(&gate);
        tunnelRequireControlInput(f.relay, f.line, false, false);
        twfRequireEqualU32(f.trace.prev_payload, 1 + 2 * (udp ? 32U : 1U), "download release lost queued DATA");
    }
    twfRequireEqualU32(f.trace.prev_payload_bytes,
                       kSpeedTestServerFrameHeaderSize +
                           (f.trace.prev_payload - 1) * (size + kSpeedTestServerFrameHeaderSize),
                       "download burst did not deliver whole DATA frames");
    workerMessagesCleanupPending(&f.env.worker);
    fixtureCloseReceiver(&f);
    fixtureCloseWorkerMessages(&f, messages);
    fixtureTeardownAfterClose(&f);
}

static void casePacingCounterBeyondMultiplyRange(uint64_t rate, bool saturated_delay)
{
    twfSetCase("SpeedTestServer large byte count preserves pacing");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    master_pool_t *messages = fixtureOpenWorkerMessages(&fixture);

    speedtestserver_lstate_t *ls = lineGetState(fixture.line, fixture.speed);
    ls->hello_received           = true;
    ls->download                 = true;
    ls->sender_finished          = false;
    ls->mode                     = kSpeedTestServerModeTcp;
    ls->payload_size             = kSpeedServerTestPayloadSize;
    ls->target_bandwidth_bps     = rate;
    ls->start_ms                 = speedtestserverNowMs() - 1000;
    ls->measure_start_ms         = ls->start_ms;
    ls->measure_end_ms           = ls->start_ms + 60000;
    ls->paced_bytes              = UINT64_MAX / 8000000ULL + 1;
    g_delayed_task_submissions   = 0;
    g_last_delay_ms              = 0;

    ls->send_scheduled = true;
    speedtestserverSendTask(fixture.speed, fixture.line);
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "pacing multiplication overflow emitted DATA early");
    twfRequireEqualU32(g_delayed_task_submissions, 1, "large byte count did not schedule one paced send");
    twfRequire(ls->send_scheduled && g_last_delay_ms > 1000, "large byte count lost its pacing deadline");
    if (saturated_delay)
        twfRequireEqualU32(g_last_delay_ms, UINT32_MAX, "large pacing delay was not safely saturated");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loop), 1, "paced send did not retain one timer");
    workerMessagesCleanupPending(&fixture.env.worker);
    fixtureCloseReceiver(&fixture);
    fixtureCloseWorkerMessages(&fixture, messages);
    fixtureTeardownAfterClose(&fixture);
}

static void requireReceivedPair(const speedtestserver_lstate_t *ls, bool verify)
{
    twfRequire(ls->receiver.bytes == 2U * kSpeedServerTestPayloadSize && ls->receiver.packets == 2,
               "SpeedTestServer did not count both DATA frames exactly once");
    twfRequire(ls->receiver.valid_packets == (verify ? 1U : 0U),
               "SpeedTestServer reported verification without checking the payload");
    twfRequire(ls->receiver.validation_errors == (verify ? 1U : 0U),
               "SpeedTestServer corruption accounting did not follow the verification setting");
    twfRequire(ls->receiver.lost_packets == 0 && ls->receiver.duplicate_packets == 0 && ls->expected_recv_sequence == 2,
               "SpeedTestServer lost frame order while consuming DATA");
    twfRequire(ls->receive.payload_len == 0, "SpeedTestServer retained bytes after complete frames");
    twfRequireNoLeakedBuffers();
}

#if WW_HAVE_SPLICE
static void caseFragmentedSpliceReceive(bool verify)
{
    twfSetCase(verify ? "SpeedTestServer verifies fragmented splice frames"
                      : "SpeedTestServer discards unverified fragmented splice frames");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestserver_lstate_t *ls = fixturePrepareReceiver(&fixture, verify, false);
    uint8_t                   frames[2 * kSpeedServerTestFrameSize];
    makeDataBytes(frames, 0, false, false);
    makeDataBytes(frames + kSpeedServerTestFrameSize, 1, false, true);

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, frames, 13, true));
    twfRequire(ls->receiver.packets == 0 && tunnelInputBytes(fixture.speed, fixture.line, true) == 13,
               "SpeedTestServer did not retain its incomplete splice header");

    const uint32_t partial_length = kSpeedTestServerFrameHeaderSize + 17;
    tunnelNextUpstreamPayload(
        fixture.prev, fixture.line, makeInputBytes(&fixture, frames + 13, partial_length - 13, false));
    twfRequire(ls->receiver.packets == 0 && ls->receive.offset == 17 &&
                   tunnelInputBytes(fixture.speed, fixture.line, true) == 0,
               "SpeedTestServer retained DATA or reported a completion before its final byte");

    tunnelNextUpstreamPayload(
        fixture.prev,
        fixture.line,
        makeInputBytes(&fixture, frames + partial_length, (uint32_t) sizeof(frames) - partial_length, true));
    requireReceivedPair(ls, verify);
    fixtureCloseReceiver(&fixture);
    fixtureTeardownAfterClose(&fixture);
}
#endif

static void caseOrdinaryUdpReceive(bool verify)
{
    twfSetCase(verify ? "SpeedTestServer verifies ordinary UDP frames"
                      : "SpeedTestServer accepts unverified ordinary UDP frames");
    speedtestserver_fixture_t fixture;
    fixtureSetupPath(&fixture, NULL, true);
    speedtestserver_lstate_t *ls = fixturePrepareReceiver(&fixture, verify, true);
    uint8_t                   frame[kSpeedServerTestFrameSize];
    makeDataBytes(frame, 0, true, false);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, frame, sizeof(frame), false));
    makeDataBytes(frame, 1, true, true);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, frame, sizeof(frame), false));
    requireReceivedPair(ls, verify);
    makeDataBytes(frame, 3, true, false);
    for (unsigned i = 0; i < 2; ++i)
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, frame, sizeof(frame), false));
    twfRequire(lineIsAlive(fixture.line) && ls->receiver.lost_packets == 1 && ls->receiver.duplicate_packets == 1 &&
                   ls->receiver.out_of_order_packets == 2,
               "UDP loss and duplication should remain measurement results");
    fixtureCloseReceiver(&fixture);
    fixtureTeardownAfterClose(&fixture);
}

static void caseTcpUpload(const speedtest_bad_frame_t *bad, unsigned trailing_bytes, bool splice)
{
    twfSetCase(bad != NULL ? bad->name : trailing_bytes ? "TCP bytes after upload END" : "TCP upload totals");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestserver_lstate_t *ls = fixturePrepareReceiver(&fixture, false, false);
    ls->warmup_ms                = 10;

    const uint16_t flags                                 = kSpeedTestServerFlagUpload | kSpeedTestServerFlagTcp;
    uint8_t        frames[3 * kSpeedServerTestFrameSize] = {0};

    speedtestserverWriteHeader(frames,
                               kSpeedTestServerFrameData,
                               flags | kSpeedTestServerFlagWarmup,
                               7,
                               kSpeedServerTestPayloadSize,
                               0,
                               0,
                               0,
                               0);
    uint32_t length = kSpeedServerTestFrameSize;
    if (bad == NULL || bad->type != kTestNextWarmup)
    {
        makeDataBytes(frames + length, 0, false, false);
        length += kSpeedServerTestFrameSize;
    }
    if (bad != NULL && bad->type != kTestEnd)
    {
        const uint16_t data_flags = bad->type == kTestData ? flags : flags | kSpeedTestServerFlagWarmup;
        speedtestserverWriteHeader(frames + length,
                                   kSpeedTestServerFrameData,
                                   data_flags,
                                   7,
                                   kSpeedServerTestPayloadSize,
                                   bad->sequence,
                                   0,
                                   0,
                                   0);
        length += kSpeedServerTestFrameSize;
    }
    else
    {
        speedtestserverWriteHeader(frames + length,
                                   kSpeedTestServerFrameEnd,
                                   flags,
                                   7,
                                   0,
                                   bad ? bad->sequence : 1,
                                   0,
                                   bad ? bad->bytes : kSpeedServerTestPayloadSize,
                                   bad ? bad->packets : 1);
        length += kSpeedTestServerFrameHeaderSize + trailing_bytes;
    }
    uint8_t reply[kSpeedTestServerFrameHeaderSize + kSpeedTestServerReportSize];
    fixture.trace.capture          = reply;
    fixture.trace.capture_capacity = sizeof(reply);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, frames, length, splice));
    const bool              success = bad == NULL && trailing_bytes == 0;
    speedtestserver_frame_t response;
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_finish == 1 && fixture.trace.prev_payload == 1,
               "TCP upload did not send one response and Finish");
    twfRequire(speedtestserverReadHeader(reply, fixture.trace.capture_len, &response) &&
                   response.type == (success ? kSpeedTestServerFrameReport : kSpeedTestServerFrameError),
               "TCP upload sent the wrong terminal frame");
    speedtestserver_tstate_t *state = tunnelGetState(fixture.speed);
    twfRequireEqualU32(atomicLoadRelaxed(&state->completed_streams), success, "wrong upload completion count");
    twfRequireNoLeakedBuffers();
    fixtureTeardownAfterClose(&fixture);
}

static void caseDataAfterUploadEnd(void)
{
    twfSetCase("SpeedTestServer rejects upload DATA while download is still active");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestserver_lstate_t *ls = fixturePrepareReceiver(&fixture, false, false);
    ls->download                 = true;
    ls->sender_finished          = false;
    uint8_t end[kSpeedTestServerFrameHeaderSize];
    speedtestserverWriteHeader(
        end, kSpeedTestServerFrameEnd, kSpeedTestServerFlagUpload | kSpeedTestServerFlagTcp, 7, 0, 0, 0, 0, 0);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, end, sizeof(end), false));
    twfRequire(lineIsAlive(fixture.line) && ls->upload_report_sent && ! ls->sender_finished,
               "upload END interrupted the download");

    uint8_t data[kSpeedServerTestFrameSize];
    makeDataBytes(data, 0, false, false);
    uint8_t reply[kSpeedTestServerFrameHeaderSize];
    fixture.trace.capture          = reply;
    fixture.trace.capture_capacity = sizeof(reply);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, data, sizeof(data), false));
    speedtestserver_frame_t error;
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_finish == 1 &&
                   speedtestserverReadHeader(reply, fixture.trace.capture_len, &error) &&
                   error.type == kSpeedTestServerFrameError,
               "DATA after upload END did not fail the stream");
    speedtestserver_tstate_t *state = tunnelGetState(fixture.speed);
    twfRequire(state->aggregate_receiver.bytes == 0 && atomicLoadRelaxed(&state->completed_streams) == 0,
               "late DATA changed upload totals or completed the stream");
    twfRequireNoLeakedBuffers();
    fixtureTeardownAfterClose(&fixture);
}

static void caseMalformedFrameLength(bool pipe_body)
{
    twfSetCase(pipe_body ? "SpeedTestServer rejects oversized splice DATA length"
                         : "SpeedTestServer rejects oversized ordinary DATA length");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    discard fixturePrepareReceiver(&fixture, false, false);
    uint8_t header[kSpeedTestServerFrameHeaderSize];
    speedtestserverWriteHeader(header,
                               kSpeedTestServerFrameData,
                               kSpeedTestServerFlagUpload | kSpeedTestServerFlagTcp,
                               7,
                               kSpeedServerTestPayloadSize + 1,
                               0,
                               0,
                               0,
                               0);

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeInputBytes(&fixture, header, sizeof(header), pipe_body));
    twfRequire(! lineIsAlive(fixture.line), "oversized DATA length did not close the borrowed line");
    twfRequireLineStateZeroed(fixture.line, fixture.speed, "oversized DATA length retained receive state");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "oversized DATA length did not Finish the real owner once");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "oversized DATA length reflected Finish away from the owner");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "oversized DATA length leaked a line reference");
    twfRequireNoLeakedBuffers();
    fixtureTeardownAfterClose(&fixture);
}

static void caseLargeTcpReceive(const speedtest_large_receive_t *test)
{
    twfSetCase("SpeedTestServer consumes a maximum DATA frame without retaining its body");
    speedtestserver_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t                   *line  = fixture.line;
    speedtestserver_lstate_t *ls    = fixturePrepareReceiver(&fixture, test->verify, false);
    speedtestserver_tstate_t *state = tunnelGetState(fixture.speed);
    ls->payload_size                = kTestDataBodySize;

    sbuf_t *header = speedtestBuffer(line, kSpeedTestServerFrameHeaderSize);
    speedtestserverWriteHeader(sbufGetMutablePtr(header),
                               kSpeedTestServerFrameData,
                               kSpeedTestServerFlagUpload | kSpeedTestServerFlagTcp,
                               7,
                               kTestDataBodySize,
                               0,
                               1,
                               0,
                               0);
    tunnelNextUpstreamPayload(fixture.prev, line, header);
    const bool     complete = test->length == kTestDataBodySize;
    const uint32_t seed     = speedtestSeed(7, 0, false);
    uint32_t       offset   = 0;
    for (;;)
    {
        twfRequire(lineIsAlive(line) && tunnelInputBytes(fixture.speed, line, true) == 0 &&
                       ! lineInputCost(line, true).charge,
                   "SpeedTestServer retained consumed input");
        twfRequireNoLeakedBuffers();
        if (offset == kTestDataBodySize)
            break;
        twfRequire(ls->receive.payload_len == kTestDataBodySize && ls->receive.offset == offset &&
                       ls->receiver.bytes == 0 && ls->receiver.packets == 0 && ls->expected_recv_sequence == 0 &&
                       ls->receiver.validation_errors == 0 && ls->receiver.valid_packets == 0 &&
                       ls->last_transit_us == 0,
                   "SpeedTestServer counted partial DATA or lost its receive offset");
        if (offset == test->length)
            break;
        sbuf_t *piece = largeDataPiece(line, test, seed, offset);
        offset += (uint32_t) sbufGetLength(piece);
        tunnelNextUpstreamPayload(fixture.prev, line, piece);
    }
    if (complete)
        twfRequire(ls->receive.payload_len == 0 && ls->receiver.packets == 1 &&
                       ls->receiver.bytes == kTestDataBodySize && ls->expected_recv_sequence == 1 &&
                       ls->receiver.valid_packets == (test->verify && ! test->corrupt_boundary) &&
                       ls->receiver.validation_errors == (test->verify && test->corrupt_boundary) &&
                       ls->last_transit_us != 0 && ls->receiver.jitter_us == 0,
                   "SpeedTestServer did not account for exactly one complete frame");
    fixtureCloseReceiver(&fixture);
    twfRequire(! lineIsAlive(line) && line->aborting == ! complete &&
                   atomicLoadRelaxed(&state->completed_streams) == 0 && fixture.trace.prev_payload == 0,
               "SpeedTestServer accepted truncated DATA or reported completion before END");
    fixtureTeardownAfterClose(&fixture);
}

int main(void)
{
    caseLargeDownload(false);
    caseLargeDownload(true);
    for (size_t i = 0; i < ARRAY_SIZE(large_receives); ++i)
        caseLargeTcpReceive(&large_receives[i]);
    caseDataBurst(false, false);
    caseDataBurst(true, false);
    caseDataBurst(false, true);
    caseDataBurst(true, true);
    casePacingCounterBeyondMultiplyRange(8000000, false);
    casePacingCounterBeyondMultiplyRange(1, true);
    caseHelloTransportMismatch(true);
    caseHelloTransportMismatch(false);
    caseFragmentedHello(false, false);
    caseFragmentedHello(false, true);
    caseHelloStopsAfterSendAdmissionClosesLine();
    caseReportRejectionFinishesRealOwner();
    caseSourceFinishesDuringError();
    caseTcpUpload(NULL, 0, false);
    for (size_t i = 0; i < ARRAY_SIZE(bad_tcp_frames); ++i)
        caseTcpUpload(&bad_tcp_frames[i], 0, false);
    caseTcpUpload(NULL, 1, false);
    caseDataAfterUploadEnd();
    caseDownloadFinish(false, kPeerClosesOnReport);
    caseDownloadFinish(false, kPeerAbortsOnReport);
    caseDownloadFinish(false, kPeerClosesOnEnd);
    caseDownloadFinish(true, kPeerClosesOnReport);
    caseDownloadFinish(true, kPeerClosesBeforeUpload);
    caseDownloadFinish(true, kPeerSendsUploadEnd);
    caseDownloadFinish(false, kPeerSendsUploadEnd);
    caseDownloadFinish(false, kPeerPausesAfterUploadEnd);
    caseDownloadFinish(false, kPeerSendsUploadEndWithHeader);
    caseDownloadFinish(false, kPeerQueuesHeaderAfterUploadEnd);
    caseDownloadFinish(false, kPeerQueuesHeaderAcrossYield);
    caseDownloadFinish(false, kPeerClosesOnEndBeforeYield);
    caseDownloadFinish(true, kPeerClosesOnEndBeforeYield);
    caseDownloadFinish(true, kPeerClosesOnReportBeforeYield);
    caseUploadReportAfterBacklog(false);
    caseUploadReportAfterBacklog(true);
    caseOrdinaryUdpReceive(false);
    caseOrdinaryUdpReceive(true);
    caseMalformedFrameLength(false);
    caseEndStopsParsingBeforeOwnerFinish(false);
#if WW_HAVE_SPLICE
    caseFragmentedHello(true, false);
    caseFragmentedHello(true, true);
    caseTcpUpload(NULL, 1, true);
    caseFragmentedSpliceReceive(false);
    caseFragmentedSpliceReceive(true);
    caseMalformedFrameLength(true);
    caseEndStopsParsingBeforeOwnerFinish(true);
#endif
    puts("speedtestserver_schedule_rejection_test: all cases passed");
    return 0;
}
