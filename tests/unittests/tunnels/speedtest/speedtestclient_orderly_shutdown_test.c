/*
 * Covers: speedtestclient orderly shutdown; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseWorkerStopDrainsOnlyItsPublishedSlots, caseRequiredStartupFailuresPropagateStartupStatus,
 * caseAcceptedQueuedTimerAdmissionClosureUsesCleanup, caseEstStopsAfterSendAdmissionClosesLine,
 * caseAckWithPausedHello, caseRepeatedEstPreservesUdpRetrySchedule,
 * caseReportRejectionClosesOwnedLine, caseAcceptedReportCancellationLeavesOwnerDrainSafe,
 * caseFragmentedReceiverFrames, caseDatagramReceiverVerification, caseMalformedReceiverLengthClosesLine
 * CTest: waterwall.speedtestclient_orderly_shutdown_test_unit
 */
#include "SpeedTestClient/interface.h"
#include "SpeedTestClient/structure.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/splice_inventory.h"
#include "fixtures/worker_shutdown.h"
#include "tunnel_progress.h"

#include "ev_memory.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "startup.h"
#include "tcp_receive_cases.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wthread.h"

#include <math.h>

enum
{
    kTestWorkers       = 2,
    kTestBufferSize    = 4096
};

typedef struct speedtestclient_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    node_t           node;
    tunnel_t        *speed;
    tunnel_t        *relay;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    master_pool_t   *line_master;
    line_t          *lines[kTestWorkers];
} speedtestclient_fixture_t;

static bool         fail_next_line_task;
static bool         fail_next_delayed_line_task;
static unsigned int delayed_line_task_submissions;
static unsigned int send_task_submissions;
static unsigned int retry_task_submissions;
static unsigned int report_task_submissions;
static uint32_t     retry_delay_ms;
static bool         hold_udp_retry_timer;
static bool         track_next_allocation;
static void        *tracked_allocation;
static size_t       tracked_free_count;

void                     *__real_memoryAllocate(size_t size);
void                     *__wrap_memoryAllocate(size_t size);
void                      __real_memoryFree(void *ptr);
void                      __wrap_memoryFree(void *ptr);
line_task_submit_result_e __real_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __real_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);

void *__wrap_memoryAllocate(size_t size)
{
    void *allocation = __real_memoryAllocate(size);
    if (track_next_allocation)
    {
        track_next_allocation = false;
        tracked_allocation    = allocation;
    }
    return allocation;
}

void __wrap_memoryFree(void *ptr)
{
    if (ptr != NULL && ptr == tracked_allocation)
    {
        tracked_free_count++;
    }
    __real_memoryFree(ptr);
}

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    if (task == speedtestclientSendTask)
    {
        send_task_submissions++;
    }
    if (! fail_next_line_task)
    {
        return __real_lineScheduleTask(line, task, t, on_cancel);
    }

    fail_next_line_task = false;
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
    delayed_line_task_submissions += 1U;
    if (task == speedtestclientWatchdogTask)
        twfRequire(! tunnelDispatchCanStartRoot(line), "HELLO startup left the creator frame before the watchdog");
    if (task == speedtestclientSendTask || task == speedtestclientRetryHelloTask)
    {
        retry_task_submissions++;
        retry_delay_ms = delay_ms;
        if (hold_udp_retry_timer)
        {
            /* Keep the real timer pending until the case makes it due. */
            delay_ms = 60000;
        }
    }
    else if (task == speedtestclientReportTask)
    {
        report_task_submissions++;
    }
    if (! fail_next_delayed_line_task)
    {
        return __real_lineScheduleDelayedTask(line, task, delay_ms, t, on_cancel);
    }

    fail_next_delayed_line_task = false;
    lineRef(line);
    if (on_cancel != NULL)
    {
        on_cancel(t, line, kLineTaskCancelAdmissionClosed);
    }
    lineUnref(line);
    return kLineTaskSubmitRejectedSettled;
}

static void fixtureSetupPath(speedtestclient_fixture_t *fixture, bool relay, const char *mode, const char *direction,
                             bool verify)
{
    memoryZero(fixture, sizeof(*fixture));
    tosWorkerEnvSetup(&fixture->env, kTestWorkers, kTestBufferSize, kTestBufferSize);

    cJSON *settings = cJSON_CreateObject();
    cJSON_AddStringToObject(settings, "mode", mode);
    cJSON_AddStringToObject(settings, "direction", direction);
    cJSON_AddBoolToObject(settings, "verify-payload", verify);
    cJSON_AddBoolToObject(settings, "terminate-on-complete", false);
    cJSON_AddNumberToObject(settings, "target-bits-per-sec", 0);
    cJSON_AddNumberToObject(settings, "start-delay-ms", 1);
    cJSON_AddNumberToObject(settings, "connection-count", kTestWorkers);
    fixture->node                    = nodeSpeedTestClientGet();
    fixture->node.name               = (char *) "speed";
    fixture->node.node_settings_json = settings;
    fixture->speed                   = speedtestclientTunnelCreate(&fixture->node);
    twfRequire(fixture->speed != NULL, "failed to create SpeedTestClient fixture tunnel");
    twfRequireEqualU32(fixture->node.required_padding_left, 48, "SpeedTestClient needs one DATA header");
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    if (relay)
    {
        fixture->relay = tunnelCreate(NULL, 0, 0);
        twfRequire(fixture->relay != NULL, "failed to create the control reader");
        tunnelBind(fixture->speed, fixture->relay);
        tunnelBind(fixture->relay, fixture->next);
    }
    else
        tunnelBind(fixture->speed, fixture->next);

    tunnel_t *path[]     = {fixture->speed, fixture->next, fixture->relay};
    fixture->chain       = twfChainCreateForWorkers(path, relay ? 3 : 2, false, kTestWorkers);
    fixture->line_master = fixture->chain->masterpool_line_pool;
}

static void fixtureSetup(speedtestclient_fixture_t *fixture)
{
    fixtureSetupPath(fixture, false, "tcp", "upload", false);
}

static line_t *publishLine(speedtestclient_fixture_t *fixture, uint32_t stream_id, bool init_sent)
{
    const wid_t wid      = (wid_t) (stream_id % kTestWorkers);
    const wid_t previous = tosSetCurrentWorker(wid);
    line_t     *line     = lineCreateForTunnel(fixture->speed, wid);

    speedtestclient_lstate_t *line_state = lineGetState(line, fixture->speed);
    speedtestclientLinestateInitialize(line_state, fixture->speed, line, stream_id);
    speedtestclient_tstate_t *state = tunnelGetState(fixture->speed);
    twfRequire(state->owned_lines[stream_id] == NULL, "SpeedTestClient fixture slot was already occupied");
    state->owned_lines[stream_id] = line;
    fixture->lines[stream_id]     = line;
    if (init_sent)
        tunnelNextUpstreamInit(fixture->speed, line);
    discard tosSetCurrentWorker(previous);
    return line;
}

static void drainWorker(speedtestclient_fixture_t *fixture, wid_t wid)
{
    const wid_t previous = tosSetCurrentWorker(wid);
    twfBeginWorkerQuiesce(getCurrentWorker());
    twfDrainWorkerDispatch(getCurrentWorker());
    speedtestclientTunnelOnWorkerStop(fixture->speed, wid, wwLifecycleProcessShutdown());
    discard tosSetCurrentWorker(previous);
}

static void fixtureTeardown(speedtestclient_fixture_t *fixture)
{
    speedtestclient_tstate_t *state = tunnelGetState(fixture->speed);
    for (uint32_t stream_id = 0; stream_id < state->connection_count; ++stream_id)
    {
        twfRequire(state->owned_lines[stream_id] == NULL, "SpeedTestClient teardown found a live owner slot");
    }
    twfChainDestroy(fixture->chain);
    if (fixture->relay)
        tunnelDestroy(fixture->relay);
    tunnelDestroy(fixture->next);
    speedtestclientTunnelDestroy(fixture->speed, wwLifecycleProcessShutdown());
    cJSON_Delete(fixture->node.node_settings_json);
    memoryFree(fixture->node.type);
    tosWorkerEnvTeardown(&fixture->env);
}

static WTHREAD_ROUTINE(finishSecondStream)
{
    speedtestclient_fixture_t *fixture = userdata;
    testWorkerBindWID(1);
    line_t                   *line = publishLine(fixture, 1, true);
    speedtestclient_lstate_t *ls   = lineGetState(line, fixture->speed);
    ls->sender.bytes               = 2;
    ls->sender_finished            = true;
    ls->received_reports           = ls->expected_reports;
    tunnelCloseFrom(fixture->next, line);
    return 0;
}

static void caseParallelStreamCompletion(void)
{
    twfSetCase("SpeedTestClient publishes all worker results before deciding the exit code");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->duration_ms              = 1000;
    state->upload                   = true;
    state->terminate_on_complete    = true;
    line_t                   *line  = publishLine(&fixture, 0, true);
    speedtestclient_lstate_t *ls    = lineGetState(line, fixture.speed);
    ls->sender.bytes                = 1;
    wthread_t finisher;
    twfRequire(threadCreate(&finisher, finishSecondStream, &fixture) == kWThreadErrorNone,
               "failed to start completing worker");
    tunnelCloseFrom(fixture.next, line);
    twfRequire(safeThreadJoin(finisher), "completing worker did not join");
    tosRequireAcceptedRequest(1);
    twfRequire(state->completed_streams == 2 && state->failed_streams == 1 && state->aggregate_sender.bytes == 3,
               "final aggregate omitted a worker result");
    fixtureTeardown(&fixture);
}

static void caseAbortedStreamFailsOnce(void)
{
    twfSetCase("SpeedTestClient reports a failed exchange when Abort skips peer Finish");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->duration_ms              = 1000;
    state->upload                   = true;
    state->terminate_on_complete    = true;
    state->connection_count         = 1;
    line_t                   *line  = publishLine(&fixture, 0, true);
    speedtestclient_lstate_t *ls    = lineGetState(line, fixture.speed);
    ls->sender.bytes                = 3;
    tunnelFailLine(fixture.next, line);
    tosRequireAcceptedRequest(1);
    twfRequire(! state->owned_lines[0] && state->completed_streams == 1 && state->failed_streams == 1 &&
                   state->aggregate_sender.bytes == 3 && ! fixture.trace.next_finish,
               "Abort lost a stream or its result");
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "Abort retained the owned line");
    fixtureTeardown(&fixture);
}

static void caseWorkerStopDrainsOnlyItsPublishedSlots(void)
{
    twfSetCase("SpeedTestClient worker stop drains its authoritative slots");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);

    publishLine(&fixture, 0, false);
    publishLine(&fixture, 1, true);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->terminate_on_complete    = true;
    speedtestclientTunnelOnQuiesceRequest(fixture.speed, wwLifecycleProcessShutdown());

    drainWorker(&fixture, 0);
    twfRequire(state->owned_lines[0] == NULL, "worker 0 did not clear its slot before close");
    twfRequire(state->owned_lines[1] == fixture.lines[1], "worker 0 drained another worker's slot");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a line that never published Init emitted Finish");

    drainWorker(&fixture, 0);
    twfRequireEqualU32(fixture.trace.next_finish, 0, "repeated worker stop reclosed an empty slot");

    drainWorker(&fixture, 1);
    twfRequire(state->owned_lines[1] == NULL, "worker 1 did not clear its slot before close");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "worker drain delivered an ordinary Finish");
    drainWorker(&fixture, 1);
    twfRequireEqualU32(fixture.trace.next_finish, 0, "repeated worker stop emitted Finish");
    twfRequire(! state->completed_streams && ! state->failed_streams, "worker drain recorded a test result");
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "worker stop retained an owned line");
    tosRequireNoProcessApiCall();

    fixtureTeardown(&fixture);
}

static void caseRequiredStartupFailuresPropagateStartupStatus(void)
{
    twfSetCase("SpeedTestClient required startup failures propagate startup status");
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->connection_count         = 1;

    tosResetProcessApi(true);
    workerMessagesCloseAdmission(getWorker(0));
    track_next_allocation        = true;
    tracked_allocation           = NULL;
    tracked_free_count           = 0;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    speedtestclientTunnelOnStart(fixture.speed);
    twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)), "required task refusal reported startup success");
    twfRequire(tracked_allocation != NULL && tracked_free_count == 1,
               "direct delayed-task refusal did not release the retained stream id exactly once");
    tosRequireNoProcessApiCall();

    fixtureTeardown(&fixture);
}

static void caseAcceptedQueuedTimerAdmissionClosureUsesCleanup(void)
{
    twfSetCase("SpeedTestClient accepted queued timer admission closure uses cleanup");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->connection_count         = 1;
    const wid_t previous_wid        = tosSetCurrentWorker(1);
    track_next_allocation           = true;
    tracked_allocation              = NULL;
    tracked_free_count              = 0;

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    speedtestclientTunnelOnStart(fixture.speed);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "accepted timer setup reported startup failure");
    twfRequire(tracked_allocation != NULL && tracked_free_count == 0,
               "accepted queued setup released its payload before settlement");

    workerMessagesCloseAdmission(getWorker(0));
    tosPumpWorker(&fixture.env, 0);
    twfRequireEqualU32((uint32_t) tracked_free_count, 1, "accepted setup cleanup did not release the stream id once");
    tosRequireNoProcessApiCall();

    discard tosSetCurrentWorker(previous_wid);
    fixtureTeardown(&fixture);
}

static void runStartupTimer(speedtestclient_fixture_t *fixture)
{
    speedtestclient_tstate_t *state = tunnelGetState(fixture->speed);
    state->connection_count         = 1;
    state->timeout_ms               = 60000;
    ww_startup_context_t startup    = {0};
    wwStartupContextBegin(&startup);
    speedtestclientTunnelOnStart(fixture->speed);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "startup timer was not admitted");

    const uint64_t deadline = speedtestclientNowMs() + 1000;
    while (fixture->trace.next_init == 0 && speedtestclientNowMs() < deadline)
    {
        twfRequire(wloopProcessEvents(fixture->env.loops[0], 10) >= 0, "startup event dispatch failed");
    }
    twfRequireEqualU32(fixture->trace.next_init, 1, "startup timer did not emit Init");
}

static void startOneStream(speedtestclient_fixture_t *fixture)
{
    runStartupTimer(fixture);
    tosPumpWorker(&fixture->env, 0);
}

static void caseStartupStopsAfterSendAdmissionClosesLine(void)
{
    twfSetCase("SpeedTestClient startup stops after send admission closes the line");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->upload                   = true;
    state->report_interval_ms       = 1000;

    fail_next_line_task = true;
    startOneStream(&fixture);

    twfRequire(state->owned_lines[0] == NULL, "send admission refusal left the owned line published");
    twfRequireEqualU32(fixture.trace.next_init, 1, "startup did not publish Init before scheduling send progress");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "send admission refusal did not emit one upstream Finish");
    twfRequireEqualU32(
        twfComponentTimers(fixture.env.loops[0]), 0, "startup armed a timer after send refusal destroyed the line");
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "startup retained the closed speed-test line");
    tosRequireNoProcessApiCall();

    fixtureTeardown(&fixture);
}

static void finishDuringInit(tunnel_t *t, line_t *line)
{
    twfNextInit(t, line);
    tunnelCloseFrom(t, line);
}

static void yieldBeforeInitFinish(tunnel_t *t, line_t *line)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, line);
    finishDuringInit(t, line);
}

static void caseFinishDuringInitSkipsHello(bool yield)
{
    twfSetCase("SpeedTestClient Finish during Init skips HELLO and watchdog");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->upload                   = true;
    state->duration_ms              = 1000;
    fixture.next->fnInitU           = yield ? yieldBeforeInitFinish : finishDuringInit;

    send_task_submissions = delayed_line_task_submissions = 0;
    runStartupTimer(&fixture);
    if (yield)
    {
        line_t *line = state->owned_lines[0];
        twfRequire(line != NULL && lineRunnableEventCount(line) == 1, "Init Finish did not cross the yield");
        speedtestclient_lstate_t *ls = lineGetState(line, fixture.speed);
        twfRequire(! ls->send_scheduled && ls->est_received && ! ls->hello_sent && ls->start_ms == 0,
                   "pending rejection released startup or began the measurement window");
        twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 0, "unfinished startup armed its watchdog");
    }
    tosPumpWorker(&fixture.env, 0);

    twfRequire(state->owned_lines[0] == NULL, "Finish during Init left the owned line published");
    twfRequireEqualU32(fixture.trace.next_init, 1, "startup did not reach the closing next node");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "startup reflected Finish back to the closing next node");
    twfRequireEqualU32(send_task_submissions, 0, "startup scheduled HELLO after the line closed");
    twfRequireEqualU32(delayed_line_task_submissions, 0, "startup submitted a watchdog despite rejection");
    twfRequire(state->completed_streams == 1 && state->failed_streams == 1, "lost or counted rejection twice");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 0, "startup armed a watchdog after the line closed");
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "startup retained the closed speed-test line");
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void pauseDuringInit(tunnel_t *t, line_t *line)
{
    twfNextInit(t, line);
    tunnelPrevDownstreamEst(t, line);
    tunnelReleaseInput(t, line, true);
    tunnelHoldPressure(t, line, true);
    twfRequireEqualU32(send_task_submissions, 0, "a release during delivery scheduled HELLO before Init returned");
}

static void casePauseDuringInitDefersHelloAndMeasurement(void)
{
    twfSetCase("SpeedTestClient pressure during Init defers HELLO and measurement");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetupPath(&fixture, false, "tcp", "download", false);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->warmup_ms                = 30;
    state->duration_ms              = 1000;
    state->report_interval_ms       = 60000;
    state->payload_size             = 256;
    fixture.next->fnInitU           = pauseDuringInit;
    uint8_t hello[kSpeedTestClientFrameHeaderSize + kSpeedTestClientHelloSize];
    fixture.trace.capture          = hello;
    fixture.trace.capture_capacity = sizeof(hello);

    send_task_submissions   = 0;
    report_task_submissions = 0;
    startOneStream(&fixture);

    line_t *line = state->owned_lines[0];
    twfRequire(line != NULL, "paused Init did not keep the stream alive");
    speedtestclient_lstate_t *ls = lineGetState(line, fixture.speed);
    twfRequire(tunnelConsumerPaused(fixture.speed, line, true) && ! ls->hello_sent && ls->start_ms == 0,
               "paused startup started the measurement window before HELLO");
    twfRequireEqualU32(send_task_submissions, 0, "startup scheduled HELLO while paused");
    twfRequireEqualU32(report_task_submissions, 0, "startup scheduled an interval report before HELLO");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 1, "paused stream lost its startup watchdog");

    tunnelReleaseInput(fixture.next, line, true);
    tosPumpWorker(&fixture.env, 0);

    speedtestclient_frame_t frame;
    twfRequire(speedtestclientReadHeader(hello, fixture.trace.capture_len, &frame) &&
                   frame.type == kSpeedTestClientFrameHello,
               "retry did not send HELLO as the first frame");
    twfRequire(ls->hello_sent && ls->start_ms == frame.timestamp_us / 1000U, "HELLO did not set the startup clock");
    twfRequire(ls->measure_start_ms == ls->start_ms + state->warmup_ms &&
                   ls->measure_end_ms == ls->measure_start_ms + state->duration_ms,
               "startup pressure truncated warmup or measurement");
    twfRequireEqualU32(send_task_submissions, 1, "retry did not schedule exactly one startup send");
    twfRequireEqualU32(report_task_submissions, 1, "first HELLO did not schedule reporting");

    drainWorker(&fixture, 0);
    fixtureTeardown(&fixture);
}

static input_result_t repeatEstDuringHello(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t                 *buf = inputTake(input);
    speedtestclient_frame_t frame;
    twfRequire(speedtestclientReadHeader(sbufGetRawPtr(buf), sbufGetLength(buf), &frame) &&
                   frame.type == kSpeedTestClientFrameHello,
               "unacknowledged UDP session sent a frame other than HELLO");
    twfRecordNextPayload(t, line, buf);

    tunnelPrevDownstreamEst(t, line);
    tunnelPrevDownstreamEst(t, line);
    twfRequireEqualU32(send_task_submissions, 1, "reentrant Est queued an extra send during HELLO");
    twfRequireEqualU32(report_task_submissions, 0, "reentrant Est queued a progress report during HELLO");
    return kInputReady;
}

static void sendUdpAck(tunnel_t *t, line_t *line)
{
    sbuf_t *ack = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(ack, kSpeedTestClientFrameHeaderSize);
    speedtestclientWriteHeader(
        sbufGetMutablePtr(ack), kSpeedTestClientFrameAck, kSpeedTestClientFlagUdp, 0, 0, 0, 0, 0, 0);
    tunnelPrevDownstreamPayload(t, line, ack);
}

static input_result_t ackDuringHello(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(t, line, buf);
    sendUdpAck(t, line);
    return kInputReady;
}

static input_result_t pauseDuringHello(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(t, line, buf);
    tunnelHoldPressure(t, line, true);
    return kInputReady;
}

static void queueEstDuringInit(tunnel_t *t, line_t *line)
{
    twfNextInit(t, line);
    for (unsigned i = 0; i <= kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, line);
}

static void caseAckDuringHello(bool queued_est)
{
    twfSetCase("SpeedTestClient ACK queued by HELLO prevents a redundant retry");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetupPath(&fixture, false, "udp", "download", false);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->duration_ms              = 1000;
    state->payload_size             = 256;
    state->report_interval_ms       = 60000;
    fixture.next->fnPayloadU        = ackDuringHello;
    if (queued_est)
        fixture.next->fnInitU = queueEstDuringInit;
    send_task_submissions = retry_task_submissions = report_task_submissions = 0;
    runStartupTimer(&fixture);
    if (queued_est)
        twfRequire(state->owned_lines[0] && lineRunnableEventCount(state->owned_lines[0]) == 1 &&
                       send_task_submissions == 1 && twfComponentTimers(fixture.env.loops[0]) == 1,
                   "queued Est delayed HELLO admission or the startup watchdog");
    tosPumpWorker(&fixture.env, 0);
    twfRequire(state->owned_lines[0] != NULL && fixture.trace.next_payload == 1, "HELLO handoff lost the stream");
    speedtestclient_lstate_t *ls = lineGetState(state->owned_lines[0], fixture.speed);
    twfRequire(ls->ack_received && ! ls->send_scheduled && ! ls->retry_scheduled && send_task_submissions == 1 &&
                   retry_task_submissions == 0 && report_task_submissions == 1,
               "queued ACK admitted another sender or retry timer");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 2, "expected only a watchdog and a progress timer");
    drainWorker(&fixture, 0);
    fixtureTeardown(&fixture);
}

static void caseAckWithPausedHello(bool upload)
{
    twfSetCase("a UDP ACK cancels a held HELLO retry only when the sender has no DATA left");
    tosResetProcessApi(true);
    speedtestclient_fixture_t f;
    fixtureSetupPath(&f, false, "udp", upload ? "upload" : "download", false);
    speedtestclient_tstate_t *state = tunnelGetState(f.speed);
    state->duration_ms              = 60000;
    state->payload_size             = 256;
    state->report_interval_ms       = 60000;
    f.next->fnPayloadU              = pauseDuringHello;
    send_task_submissions = retry_task_submissions = 0;
    startOneStream(&f);

    line_t *line = state->owned_lines[0];
    twfRequire(line && f.trace.next_payload == 1 && tunnelRetryPending(f.speed, line, true) &&
                   ! retry_task_submissions && send_task_submissions == 1,
               "HELLO did not leave its retry with WW under pressure");
    lineRef(line);
    speedtestclient_lstate_t *ls = lineGetState(line, f.speed);
    sendUdpAck(f.next, line);
    twfRequire(lineCanStartWork(line, f.speed) && ls->ack_received && ! ls->send_scheduled &&
                   tunnelRetryPending(f.speed, line, true) == upload && tunnelConsumerPaused(f.speed, line, true),
               "ACK stranded a HELLO retry or consumed the pending DATA sender");
    tunnelReleaseInput(f.next, line, true);
    twfRequire(lineCanStartWork(line, f.next) && send_task_submissions == (upload ? 2U : 1U),
               "the first release missed the DATA sender or restarted HELLO");
    tunnelReleaseInput(f.next, line, true);
    twfRequire(lineCanStartWork(line, f.speed) && ! tunnelRetryPending(f.speed, line, true) &&
                   ls->send_scheduled == upload && send_task_submissions == (upload ? 2U : 1U) &&
                   ! retry_task_submissions && twfComponentTimers(f.env.loops[0]) == 2,
               "repeated release changed the sender or the report and watchdog timers");
    lineUnref(line);
    drainWorker(&f, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&f);
}

static void caseRepeatedEstPreservesUdpRetrySchedule(void)
{
    twfSetCase("SpeedTestClient repeated Est preserves the UDP handshake retry schedule");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetupPath(&fixture, false, "udp", "upload", false);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->duration_ms              = 1000;
    state->payload_size             = 256;
    state->report_interval_ms       = 120000;
    fixture.next->fnPayloadU        = repeatEstDuringHello;
    send_task_submissions           = 0;
    retry_task_submissions          = 0;
    report_task_submissions         = 0;
    hold_udp_retry_timer            = true;
    startOneStream(&fixture);
    line_t *line = state->owned_lines[0];
    twfRequire(line != NULL, "UDP startup closed the line");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "startup without Est did not send the first HELLO");
    twfRequireEqualU32(retry_task_submissions, 1, "first HELLO armed more than one retry");
    twfRequireEqualU32(retry_delay_ms, 250, "Est changed the UDP handshake retry interval");
    twfRequireEqualU32(
        twfComponentTimers(fixture.env.loops[0]), 3, "expected watchdog, retry, and progress report timers");

    /* Further notifications must preserve the pending retry and report. */
    tunnelPrevDownstreamEst(fixture.next, line);
    tosPumpWorker(&fixture.env, 0);
    twfRequireEqualU32(fixture.trace.next_payload, 1, "repeated Est sent HELLO while its retry was pending");
    twfRequireEqualU32(send_task_submissions, 1, "repeated Est queued another immediate send");
    twfRequireEqualU32(retry_task_submissions, 1, "repeated Est restarted the pending retry");
    twfRequireEqualU32(report_task_submissions, 1, "repeated Est restarted progress reporting");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 3, "repeated Est created an extra timer root");

    /* ACK supersedes a pending retry. The expired retry must leave a
     * newly armed DATA pacing turn untouched. */
    speedtestclient_lstate_t *ls = lineGetState(line, fixture.speed);
    state->target_bandwidth_bps = 8;
    ls->paced_bytes             = 4096;
    sendUdpAck(fixture.next, line);
    tosPumpWorker(&fixture.env, 0);
    twfRequire(ls->ack_received && ls->retry_scheduled && ls->send_scheduled, "ACK lost independent pacing");
    const unsigned int submissions = delayed_line_task_submissions;
    speedtestclientRetryHelloTask(fixture.speed, line);
    tosPumpWorker(&fixture.env, 0);
    twfRequire(! ls->retry_scheduled && ls->send_scheduled, "expired UDP retry consumed the DATA sender");
    twfRequireEqualU32(delayed_line_task_submissions, submissions, "expired retry posted a second pacing timer");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "expired HELLO retry overwrote ACK");
    hold_udp_retry_timer = false;
    drainWorker(&fixture, 0);
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "UDP retry test retained its owned line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseReportRejectionClosesOwnedLine(void)
{
    twfSetCase("SpeedTestClient report rejection closes the owned line");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->connection_count         = 1;
    state->report_interval_ms       = 1000;
    line_t *line                    = publishLine(&fixture, 0, true);

    lineRef(line);
    delayed_line_task_submissions = 0;
    fail_next_delayed_line_task   = true;
    speedtestclientScheduleReport(fixture.speed, line, lineGetState(line, fixture.speed));

    twfRequire(! lineIsAlive(line), "report refusal left the owned speed-test line alive");
    twfRequire(state->owned_lines[0] == NULL, "report refusal left the owned line published");
    twfRequireLineStateZeroed(line, fixture.speed, "report refusal retained its latch or line state");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "report refusal did not emit one upstream Finish");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "report refusal armed a second report");

    lineUnref(line);
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "report refusal retained the owned line");
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

typedef enum upload_release_e
{
    kRejectContinuation,
    kResumeBeforeCapacity,
    kCapacityBeforeResume
} upload_release_t;

static input_result_t receiveUploadPiece(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    requireDataPiece(
        line, buf, kTunnelPayloadHandoffBytes, twfTrace(next)->next_payload ? 0 : kSpeedTestClientFrameHeaderSize);
    twfRecordNextPayload(next, line, buf);
    return kInputReady;
}

static void caseLargeUpload(upload_release_t release)
{
    twfSetCase("a blocked maximum TCP DATA frame keeps one header and one sequence across worker turns");
    tosResetProcessApi(true);
    speedtestclient_fixture_t f;
    fixtureSetupPath(&f, true, "tcp", "upload", true);
    f.next->fnPayloadU              = receiveUploadPiece;
    speedtestclient_tstate_t *state = tunnelGetState(f.speed);
    state->payload_size             = kSpeedTestClientMaxPayloadSize;
    line_t                   *line  = publishLine(&f, 0, true);
    speedtestclient_lstate_t *ls    = lineGetState(line, f.speed);
    ls->hello_sent = ls->ack_received = true;
    ls->measure_end_ms                = speedtestclientNowMs() + 60000;
    f.trace.capture_capacity          = kSpeedTestClientFrameHeaderSize + state->payload_size;
    f.trace.capture                   = memoryAllocate(f.trace.capture_capacity);
    twf_payload_gate_t gate           = {0};
    // A protocol waiting for control traffic keeps reading while its sink
    // is held. This lets the producer reach the independent data limit.
    tunnelRequireControlInput(f.relay, line, true, true);
    twfParkPayload(&gate, f.next, line, true);
    twfRequire(speedtestclientScheduleSend(f.speed, line, ls), "upload scheduling failed");
    // The first header adds wire bytes but uses the same storage charge.
    // The piece crossing high water must still be handed off intact.
    buffer_pool_fit_t fit;
    twfRequire(
        bufferpoolQueryBestFit(f.env.pools[0], kTunnelPayloadHandoffBytes, kSpeedTestClientFrameHeaderSize, &fit),
        "could not size a full DATA piece");
    unsigned staged = 0;
    while (lineQueuedCost(line, true).charge < kLinePayloadLimit / 2)
    {
        discard wloopProcessEvents(f.env.loops[0], 0);
        ++staged;
        const buffer_budget_cost_t cost = lineQueuedCost(line, true);
        twfRequire(cost.bytes == kSpeedTestClientFrameHeaderSize + staged * kTunnelPayloadHandoffBytes &&
                       cost.charge == staged * (fit.allocation_charge + tunnelQueuedEventSize()),
                   "upload queue charged DATA framing twice or lost body bytes");
        twfRequire(lineQueuedPayloadCount(line, true) == staged &&
                       staged < state->payload_size / kTunnelPayloadHandoffBytes,
                   "upload stalled before high water or bypassed its per-turn bound");
    }
    const unsigned posted = send_task_submissions;
    for (unsigned i = 0; i < 2; ++i)
        discard wloopProcessEvents(f.env.loops[0], 0);
    twfRequire(! f.trace.next_payload && ls->data.offset == staged * kTunnelPayloadHandoffBytes &&
                   lineQueuedPayloadCount(line, true) == staged && ! ls->send_scheduled && ! ls->sender.packets &&
                   send_task_submissions == posted && tunnelRetryPending(f.speed, line, true),
               "blocked DATA skipped a piece or failed to park at half capacity");
    if (release == kRejectContinuation)
    {
        lineRef(line);
        fail_next_line_task = true;
        twfReleasePayload(&gate);
        if (fail_next_line_task)
            discard wloopProcessEvents(f.env.loops[0], 0);
        twfRequire(! fail_next_line_task && ! lineIsAlive(line) && line->aborting && ! f.trace.next_finish &&
                       f.trace.capture_len == kSpeedTestClientFrameHeaderSize + staged * kTunnelPayloadHandoffBytes &&
                       state->completed_streams == 1 && state->failed_streams == 1,
                   "refused DATA continuation published an orderly truncated frame");
        lineUnref(line);
        memoryFree(f.trace.capture);
        workerMessagesCleanupPending(&f.env.workers[0]);
        tosRequireNoProcessApiCall();
        fixtureTeardown(&f);
        return;
    }
    tunnelHoldPressure(f.relay, line, true);
    if (release == kResumeBeforeCapacity)
        tunnelReleaseInput(f.relay, line, true);
    else
        twfReleasePayload(&gate);
    for (unsigned i = 0; i < staged; ++i)
        discard wloopProcessEvents(f.env.loops[0], 0);
    twfRequire(f.trace.next_payload == (release == kResumeBeforeCapacity ? 0 : staged) &&
                   ls->data.offset == staged * kTunnelPayloadHandoffBytes && ! ls->send_scheduled &&
                   send_task_submissions == posted,
               "clearing one hold restarted DATA or stopped replay of admitted pieces");
    if (release == kResumeBeforeCapacity)
        twfReleasePayload(&gate);
    else
        tunnelReleaseInput(f.relay, line, true);
    tunnelRequireControlInput(f.relay, line, true, false);
    ls->measure_end_ms = speedtestclientNowMs(); // END must wait for the remaining DATA bytes.
    for (unsigned i = 0; i < staged && tunnelPayloadPending(line, true); ++i)
        discard wloopProcessEvents(f.env.loops[0], 0);
    // A producer retry can run on a later turn after the final queued piece.
    if (! ls->send_scheduled)
        discard wloopProcessEvents(f.env.loops[0], 0);
    twfRequire(f.trace.next_payload == staged && ! tunnelPayloadPending(line, true) && ls->send_scheduled &&
                   send_task_submissions == posted + 1 && ! tunnelRetryPending(f.speed, line, true),
               "release lost queued DATA or failed to admit exactly one continuation");
    for (unsigned i = f.trace.next_payload; i < state->payload_size / kTunnelPayloadHandoffBytes; ++i)
    {
        discard wloopProcessEvents(f.env.loops[0], 0);
        twfRequireEqualU32(f.trace.capture_len,
                           kSpeedTestClientFrameHeaderSize + (i + 1U) * kTunnelPayloadHandoffBytes,
                           "upload duplicated its header, stalled or skipped a piece");
    }
    speedtestclient_frame_t frame;
    twfRequire(speedtestclientReadHeader(f.trace.capture, f.trace.capture_len, &frame) &&
                   frame.type == kSpeedTestClientFrameData && frame.sequence == 0 &&
                   (frame.flags & kSpeedTestClientFlagUpload) && ! (frame.flags & kSpeedTestClientFlagDownload) &&
                   frame.payload_len == state->payload_size && ls->sender.bytes == state->payload_size &&
                   ls->sender.packets == 1 && ls->next_send_sequence == 1 &&
                   speedtestVerifyPattern(frame.payload, frame.payload_len, speedtestSeed(0, 0, false)),
               "maximum TCP DATA frame changed wire bytes or logical accounting");
    memoryFree(f.trace.capture);
    f.trace.capture = NULL;
    drainWorker(&f, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&f);
}

static void caseDataBurst(bool udp)
{
    twfSetCase("SpeedTestClient yields after one TCP DATA frame and keeps UDP bursts");
    tosResetProcessApi(true);
    speedtestclient_fixture_t f;
    fixtureSetupPath(&f, false, udp ? "udp" : "tcp", "upload", false);
    speedtestclient_tstate_t *state = tunnelGetState(f.speed);
    state->payload_size             = udp ? kSpeedTestClientMaxUdpPayloadSize : 256;
    line_t                   *line  = publishLine(&f, 0, true);
    speedtestclient_lstate_t *ls    = lineGetState(line, f.speed);
    ls->hello_sent                  = true;
    ls->ack_received                = true;
    ls->measure_end_ms              = speedtestclientNowMs() + 60000;
    twfRequire(speedtestclientScheduleSend(f.speed, line, ls), "upload scheduling failed");
    for (unsigned i = 1; i <= 2; ++i)
    {
        discard wloopProcessEvents(f.env.loops[0], 0);
        twfRequireEqualU32(f.trace.next_payload, i * (udp ? 32U : 1U), "unexpected upload burst");
        twfRequireEqualU32(f.trace.next_payload_bytes,
                           f.trace.next_payload * (state->payload_size + kSpeedTestClientFrameHeaderSize),
                           "upload burst did not deliver whole DATA frames");
    }
    drainWorker(&f, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&f);
}

static void casePacingCounterBeyondMultiplyRange(uint64_t rate, bool saturated_delay)
{
    twfSetCase("SpeedTestClient large byte count preserves pacing");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->connection_count         = 1;
    state->mode                     = kSpeedTestClientModeTcp;
    state->upload                   = true;
    state->duration_ms              = 60000;
    state->payload_size             = 256;
    state->target_bandwidth_bps     = rate;
    line_t                   *line  = publishLine(&fixture, 0, true);
    speedtestclient_lstate_t *ls    = lineGetState(line, fixture.speed);
    ls->hello_sent                  = true;
    ls->est_received                = true;
    ls->start_ms                    = speedtestclientNowMs() - 1000;
    ls->measure_start_ms            = ls->start_ms;
    ls->measure_end_ms              = ls->start_ms + state->duration_ms;
    ls->paced_bytes                 = UINT64_MAX / 8000000ULL + 1;
    delayed_line_task_submissions   = 0;
    retry_task_submissions          = 0;
    retry_delay_ms                  = 0;

    ls->send_scheduled = true;
    speedtestclientSendTask(fixture.speed, line);
    twfRequireEqualU32(fixture.trace.next_payload, 0, "pacing multiplication overflow emitted DATA early");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "large byte count did not schedule one paced send");
    twfRequire(ls->send_scheduled && retry_task_submissions == 1 && retry_delay_ms > 1000,
               "large byte count lost its pacing deadline");
    if (saturated_delay)
        twfRequireEqualU32(retry_delay_ms, UINT32_MAX, "large pacing delay was not safely saturated");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 1, "paced send did not retain one timer");
    drainWorker(&fixture, 0);
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.line_master), 0, "paced send retained its owned line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseAcceptedReportCancellationLeavesOwnerDrainSafe(void)
{
    twfSetCase("SpeedTestClient accepted report cancellation leaves owner drain safe");
    tosResetProcessApi(true);
    speedtestclient_fixture_t fixture;
    fixtureSetup(&fixture);

    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->connection_count         = 1;
    state->report_interval_ms       = 60000;
    line_t *line                    = publishLine(&fixture, 0, true);

    delayed_line_task_submissions = 0;
    speedtestclientScheduleReport(fixture.speed, line, lineGetState(line, fixture.speed));
    twfRequireEqualU32(delayed_line_task_submissions, 1, "accepted report used the wrong number of submissions");
    twfRequireEqualU32((uint32_t) fixture.env.loops[0]->ntimers, 1, "accepted report did not arm its timer");

    lineRef(line);
    drainWorker(&fixture, 0);
    twfRequireEqualU32((uint32_t) fixture.env.loops[0]->ntimers, 0, "quiescence did not cancel the accepted report");
    twfRequire(state->owned_lines[0] == NULL, "owner drain left the canceled-report line published");
    twfRequire(line->aborting && ! fixture.trace.next_finish && ! state->completed_streams && ! state->failed_streams,
               "owner drain delivered Finish or recorded a verdict for an unfinished stream");
    twfReleaseObservedLine(line);
    twfRequireEqualU32(
        masterpoolGetCheckedOut(fixture.line_master), 0, "owner drain retained the canceled-report line");
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static line_t *prepareReceiver(speedtestclient_fixture_t *fixture, bool verify_payload, uint8_t mode)
{
    tosResetProcessApi(true);
    fixtureSetupPath(fixture, false, mode == kSpeedTestClientModeUdp ? "udp" : "tcp", "download", verify_payload);
    speedtestclient_tstate_t *state = tunnelGetState(fixture->speed);
    state->connection_count         = 1;
    state->duration_ms              = 1000;
    state->payload_size             = 256;
    line_t                   *line  = publishLine(fixture, 0, true);
    speedtestclient_lstate_t *ls    = lineGetState(line, fixture->speed);
    ls->hello_sent = ls->ack_received = true;
    return line;
}

static sbuf_t *receiverInput(line_t *line, const uint8_t *bytes, uint32_t length, bool splice)
{
    twfRequire(length <= kTestBufferSize, "receiver fixture input exceeds one small pipe write");
    buffer_pool_t *pool = lineGetBufferPool(line);
#if WW_HAVE_SPLICE
    if (splice)
    {
        sbuf_t *buf = bufferpoolGetSpliceBuffer(pool);
        twfRequire(buf != NULL, "failed to create receiver fixture private pipe");
        twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], bytes, length) == (ssize_t) length,
                   "failed to populate receiver fixture private pipe");
        buf->capacity = buf->initial_headroom + length;
        sbufSetLength(buf, length);
        return buf;
    }
#else
    twfRequire(! splice, "splice receiver fixture selected on an unsupported build");
#endif
    sbuf_t *buf = bufferpoolGetLargeBuffer(pool);
    memoryCopy(sbufGetMutablePtr(buf), bytes, length);
    sbufSetLength(buf, length);
    return buf;
}

static uint32_t receiverDataFrame(uint8_t *bytes, uint32_t length, uint64_t sequence, bool correct_pattern,
                                  uint8_t mode)
{
    const uint16_t flags = kSpeedTestClientFlagDownload |
                           (mode == kSpeedTestClientModeUdp ? kSpeedTestClientFlagUdp : kSpeedTestClientFlagTcp);
    speedtestclientWriteHeader(bytes, kSpeedTestClientFrameData, flags, 0, length, sequence, 0, 0, 0);
    speedtestFillPattern(bytes + kSpeedTestClientFrameHeaderSize, length, speedtestSeed(0, sequence, true));
    if (! correct_pattern)
    {
        bytes[kSpeedTestClientFrameHeaderSize] ^= 0x80U;
    }
    return kSpeedTestClientFrameHeaderSize + length;
}

static void requireReceiverStats(speedtestclient_lstate_t *ls, bool verify_payload)
{
    twfRequire(ls->receiver.bytes == 54 && ls->receiver.packets == 2,
               "receiver did not count both complete DATA frames exactly once");
    twfRequire(ls->receiver.valid_packets == (verify_payload ? 1U : 0U),
               "receiver claimed unchecked or corrupt payload was verified");
    twfRequire(ls->receiver.validation_errors == (verify_payload ? 1U : 0U),
               "receiver did not honor the configured payload verification policy");
    twfRequire(ls->expected_recv_sequence == 2 && ls->receiver.lost_packets == 0 && ls->receiver.duplicate_packets == 0,
               "receiver changed sequence accounting while consuming frame bodies");
}

static void caseFragmentedReceiverFrames(bool verify_payload, bool splice)
{
    twfSetCase(splice ? "SpeedTestClient mixed ordinary/private-pipe receive frames"
                      : "SpeedTestClient fragmented ordinary receive frames");
    speedtestclient_fixture_t fixture;
    line_t                   *line = prepareReceiver(&fixture, verify_payload, kSpeedTestClientModeTcp);
    speedtestclient_lstate_t *ls   = lineGetState(line, fixture.speed);
    uint8_t                   wire[2 * kSpeedTestClientFrameHeaderSize + 54];
    uint32_t                  first = receiverDataFrame(wire, 23, 0, true, kSpeedTestClientModeTcp);
    uint32_t                  total = first + receiverDataFrame(wire + first, 31, 1, false, kSpeedTestClientModeTcp);

    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, wire, 7, false));
    twfRequire(lineIsAlive(line) && ls->receiver.packets == 0,
               "an incomplete DATA header closed the line or counted a packet");
    const uint32_t partial = kSpeedTestClientFrameHeaderSize + 12;
    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, wire + 7, partial - 7, splice));
    twfRequire(lineIsAlive(line) && ls->receiver.packets == 0 && ls->receive.offset == 12 &&
                   tunnelInputBytes(fixture.speed, line, false) == 0,
               "an incomplete DATA body was retained or counted before completion");

    /* This delivery completes frame one and contains all of frame two.
     * Count the first frame before the next header changes the metadata. */
    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, wire + partial, total - partial, splice));
    twfRequire(lineIsAlive(line), "DATA reception unexpectedly closed the line");
    requireReceiverStats(ls, verify_payload);
    twfRequire(tunnelInputBytes(fixture.speed, line, false) == 0, "receiver retained consumed frame bytes");
    twfRequireNoLeakedBuffers();
    drainWorker(&fixture, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseDatagramReceiverVerification(bool verify_payload)
{
    twfSetCase("SpeedTestClient datagram payload verification policy");
    speedtestclient_fixture_t fixture;
    line_t                   *line = prepareReceiver(&fixture, verify_payload, kSpeedTestClientModeUdp);
    uint8_t                   wire[kSpeedTestClientFrameHeaderSize + 31];
    uint32_t                  length = receiverDataFrame(wire, 23, 0, true, kSpeedTestClientModeUdp);
    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, wire, length, false));
    length = receiverDataFrame(wire, 31, 1, false, kSpeedTestClientModeUdp);
    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, wire, length, false));
    twfRequire(lineIsAlive(line), "datagram reception unexpectedly closed the line");
    speedtestclient_lstate_t *ls = lineGetState(line, fixture.speed);
    requireReceiverStats(ls, verify_payload);
    length = receiverDataFrame(wire, 31, 3, true, kSpeedTestClientModeUdp);
    for (unsigned i = 0; i < 2; ++i)
        tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, wire, length, false));
    twfRequire(lineIsAlive(line) && ls->receiver.lost_packets == 1 && ls->receiver.duplicate_packets == 1 &&
                   ls->receiver.out_of_order_packets == 2,
               "UDP loss and duplication should remain measurement results");
    twfRequireNoLeakedBuffers();
    drainWorker(&fixture, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseBadTcpDownload(const speedtest_bad_frame_t *bad)
{
    twfSetCase(bad->name);
    speedtestclient_fixture_t fixture;
    line_t                   *line  = prepareReceiver(&fixture, false, kSpeedTestClientModeTcp);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    state->warmup_ms                = 10;
    const uint16_t flags            = kSpeedTestClientFlagDownload | kSpeedTestClientFlagTcp;
    uint8_t        frames[3 * (kSpeedTestClientFrameHeaderSize + 256)] = {0};
    speedtestclientWriteHeader(
        frames, kSpeedTestClientFrameData, flags | kSpeedTestClientFlagWarmup, 0, 256, 0, 0, 0, 0);
    uint32_t length = kSpeedTestClientFrameHeaderSize + 256;
    if (bad->type != kTestNextWarmup)
        length += receiverDataFrame(frames + length, 256, 0, true, kSpeedTestClientModeTcp);
    if (bad->type == kTestEnd)
    {
        speedtestclientWriteHeader(
            frames + length, kSpeedTestClientFrameEnd, flags, 0, 0, bad->sequence, 0, bad->bytes, bad->packets);
        length += kSpeedTestClientFrameHeaderSize;
    }
    else
    {
        const uint16_t data_flags = bad->type == kTestData ? flags : flags | kSpeedTestClientFlagWarmup;
        speedtestclientWriteHeader(
            frames + length, kSpeedTestClientFrameData, data_flags, 0, 256, bad->sequence, 0, 0, 0);
        length += kSpeedTestClientFrameHeaderSize + 256;
    }
    lineRef(line);
    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, frames, length, false));
    twfRequire(! lineIsAlive(line) && state->failed_streams == 1 && fixture.trace.next_finish == 1,
               "invalid TCP download did not fail before REPORT");
    twfRequireLineStateZeroed(line, fixture.speed, "failed TCP download retained parser state");
    lineUnref(line);
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

typedef enum
{
    kCleanDownload,
    kSplitReport,
    kMissingReportBody,
    kEarlyReport,
    kDataAfterEnd,
    kDuplicateEnd,
    kTrailingByte,
    kQueuedByte,
    kQueuedPause,
    kServerError
} download_result_t;

static input_result_t queueFinalReportAndByte(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(next, line, buf);
    const uint8_t extra = 0;
    tunnelPrevDownstreamPayload(next, line, receiverInput(line, &extra, 1, false));
    return kInputReady;
}

static input_result_t queueFinalReportAndPause(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(next, line, buf);
    tunnelHoldPressure(next, line, true);
    return kInputReady;
}

static void caseTerminalFrameStopsParser(bool splice, download_result_t result)
{
    twfSetCase("SpeedTestClient TCP download END and final REPORT");
    speedtestclient_fixture_t fixture;
    line_t                   *line  = prepareReceiver(&fixture, false, kSpeedTestClientModeTcp);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);

    const uint16_t flags   = kSpeedTestClientFlagDownload | kSpeedTestClientFlagTcp;
    const bool     success = result == kCleanDownload || result == kSplitReport || result == kQueuedPause;
    uint32_t       length  = 0;

    uint8_t frames[3 * kSpeedTestClientFrameHeaderSize + kSpeedTestClientReportSize] = {0};
    if (result != kEarlyReport && result != kServerError)
    {
        speedtestclientWriteHeader(frames, kSpeedTestClientFrameEnd, flags, 0, 0, 0, 0, 0, 0);
        length += kSpeedTestClientFrameHeaderSize;
    }
    if (result == kServerError)
    {
        speedtestclientWriteHeader(frames, kSpeedTestClientFrameError, flags, 0, 0, 0, 0, 0, 0);
        length = 2 * kSpeedTestClientFrameHeaderSize;
    }
    else if (result == kDataAfterEnd)
        length += receiverDataFrame(frames + length, 1, 0, true, kSpeedTestClientModeTcp);
    else if (result == kDuplicateEnd)
    {
        speedtestclientWriteHeader(frames + length, kSpeedTestClientFrameEnd, flags, 0, 0, 0, 0, 0, 0);
        length += kSpeedTestClientFrameHeaderSize;
    }
    else
    {
        speedtestclientWriteHeader(frames + length,
                                   kSpeedTestClientFrameReport,
                                   flags | kSpeedTestClientFlagSender,
                                   0,
                                   kSpeedTestClientReportSize,
                                   0,
                                   0,
                                   0,
                                   0);
        length += kSpeedTestClientFrameHeaderSize + kSpeedTestClientReportSize;
        if (result == kTrailingByte)
            ++length;
    }

    lineRef(line);
    if (result == kSplitReport || result == kMissingReportBody)
    {
        const uint32_t tail = result == kSplitReport ? 1 : kSpeedTestClientReportSize;
        frames[length - 1]  = 7; // Final byte of the remote jitter measurement.
        tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, frames, length - tail, splice));
        requireIncompleteControl(
            fixture.speed, line, false, kSpeedTestClientFrameHeaderSize + kSpeedTestClientReportSize - tail);
        const speedtestclient_lstate_t *ls = lineGetState(line, fixture.speed);
        twfRequire(ls->receiver_finished && ! ls->received_reports && ! state->completed_streams,
                   "partial REPORT completed a download");
        if (result == kSplitReport)
        {
            tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, frames + length - tail, tail, false));
            twfRequire(state->aggregate_remote_sender.jitter_us == 7, "lost the final byte of a split REPORT");
        }
        else
            tunnelCloseFrom(fixture.next, line);
        twfRequire(line->aborting == ! success && ! lineInputCost(line, false).charge,
                   "split REPORT left input charged or misclassified EOF");
    }
    else if (result == kQueuedByte || result == kQueuedPause)
    {
        fixture.next->fnPayloadU = result == kQueuedByte ? queueFinalReportAndByte : queueFinalReportAndPause;
        tunnelNextUpstreamPayload(fixture.speed, line, receiverInput(line, frames, length, splice));
    }
    else
        tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, frames, length, splice));
    twfRequire(! lineIsAlive(line) && state->owned_lines[0] == NULL,
               "terminal frame left the owned line alive or published");
    twfRequireLineStateZeroed(line, fixture.speed, "terminal frame retained parser state");
    twfRequireEqualU32(
        fixture.trace.next_finish, result != kMissingReportBody, "missing or reflected transport Finish");
    twfRequireEqualU32(state->completed_streams, 1, "wrong completion count");
    twfRequireEqualU32(state->failed_streams, success ? 0 : 1, "wrong terminal result");
    lineUnref(line);
    twfRequireNoLeakedBuffers();
    drainWorker(&fixture, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseMalformedReceiverLengthClosesLine(bool splice)
{
    twfSetCase("SpeedTestClient rejects malformed DATA length with verification disabled");
    speedtestclient_fixture_t fixture;
    line_t                   *line  = prepareReceiver(&fixture, false, kSpeedTestClientModeTcp);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    uint8_t                   header[kSpeedTestClientFrameHeaderSize];
    speedtestclientWriteHeader(
        header, kSpeedTestClientFrameData, kSpeedTestClientFlagDownload, 0, state->payload_size + 1U, 0, 0, 0, 0);
    lineRef(line);
    tunnelPrevDownstreamPayload(fixture.next, line, receiverInput(line, header, sizeof(header), splice));
    twfRequire(! lineIsAlive(line) && state->owned_lines[0] == NULL,
               "malformed DATA length left the owned line alive or published");
    twfRequireLineStateZeroed(line, fixture.speed, "malformed DATA length retained parser state");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "malformed DATA length did not finish transport once");
    lineUnref(line);
    twfRequireNoLeakedBuffers();
    drainWorker(&fixture, 0);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void requireConstructorSettings(cJSON *settings, bool accepted, uint64_t bandwidth, uint32_t timeout_ms)
{
    node_t               node    = {.node_settings_json = settings};
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t                 *speed       = speedtestclientTunnelCreate(&node);
    const ww_startup_result_t result      = wwStartupContextEnd(&startup);
    const bool                constructed = speed != NULL;
    if (constructed)
    {
        if (accepted)
        {
            const speedtestclient_tstate_t *state = tunnelGetState(speed);
            twfRequire(wwStartupSucceeded(result), "valid settings recorded a startup failure");
            twfRequire(state->target_bandwidth_bps == bandwidth && state->timeout_ms == timeout_ms,
                       "constructor changed valid bandwidth or timeout boundary");
        }
        speedtestclientTunnelDestroy(speed, wwLifecycleStartupRollback());
    }
    cJSON_Delete(settings);
    twfRequire(constructed == accepted, "SpeedTestClient accepted invalid numeric bounds or rejected valid settings");
}

static void caseConstructorInputRequirement(void)
{
    twfSetCase("SpeedTestClient sizes the largest required downstream read");
    const struct
    {
        const char *mode;
        const char *direction;
        bool        verify;
        uint32_t    payload;
        size_t      expected;
    } cases[] = {
        {"udp", "download", true, 4096, 0},
        {"tcp", "upload", true, kTestDataBodySize, 120},
        {"tcp", "download", false, kTestDataBodySize, 120},
        {"tcp", "download", true, 1, 120},
        {"tcp", "both", true, 4096, 4096},
        {"tcp", "download", true, kTestDataBodySize, 65536},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        cJSON *settings = cJSON_CreateObject();
        cJSON_AddStringToObject(settings, "mode", cases[i].mode);
        cJSON_AddStringToObject(settings, "direction", cases[i].direction);
        cJSON_AddBoolToObject(settings, "verify-payload", cases[i].verify);
        cJSON_AddNumberToObject(settings, "payload-size", cases[i].payload);
        node_t               node    = {.node_settings_json = settings};
        ww_startup_context_t startup = {0};
        wwStartupContextBegin(&startup);
        tunnel_t                 *speed  = speedtestclientTunnelCreate(&node);
        const ww_startup_result_t result = wwStartupContextEnd(&startup);
        twfRequire(speed && wwStartupSucceeded(result) && speed->required_input_upstream == 0 &&
                       speed->required_input_downstream == cases[i].expected,
                   "SpeedTestClient gathered unnecessary DATA or omitted the fixed REPORT");
        speedtestclientTunnelDestroy(speed, wwLifecycleStartupRollback());
        cJSON_Delete(settings);
    }
}

static void caseConstructorBandwidthBounds(void)
{
    const struct
    {
        const char *key;
        double      value;
        bool        accepted;
        uint64_t    expected;
    } cases[] = {{"target-bits-per-sec", 0x1p64, false, 0},
                 {"udp-target-bits-per-sec", 0x1p64, false, 0},
                 {"target-megabits-per-sec", INFINITY, false, 0},
                 {"target-bits-per-sec", NAN, false, 0},
                 {"target-bits-per-sec", INFINITY, false, 0},
                 {"target-bits-per-sec", 0, true, 0},
                 {"target-bits-per-sec", 1.5, true, 2},
                 {"target-bits-per-sec", 0x1.fffffffffffffp63, true, UINT64_MAX - UINT64_C(2047)}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        twfSetCase("SpeedTestClient bandwidth conversion bounds");
        cJSON *settings = cJSON_CreateObject();
        cJSON_AddNumberToObject(settings, cases[i].key, cases[i].value);
        requireConstructorSettings(
            settings, cases[i].accepted, cases[i].expected, kSpeedTestClientDefaultDurationMs + 30000);
    }
}

static void caseConstructorTimeoutBounds(void)
{
    const struct
    {
        int      duration_ms;
        int      warmup_ms;
        int      timeout_ms;
        bool     accepted;
        uint32_t expected;
    } cases[] = {{INT_MAX, INT_MAX, 0, false, 0},
                 {INT_MAX, INT_MAX, INT_MAX, false, 0},
                 {INT_MAX, 0, 0, false, 0},
                 {INT_MAX - 30000, 0, 0, true, INT_MAX},
                 {INT_MAX - 29999, 0, 0, false, 0},
                 {INT_MAX - 1, 0, INT_MAX, true, INT_MAX}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        twfSetCase("SpeedTestClient timeout arithmetic bounds");
        cJSON *settings = cJSON_CreateObject();
        cJSON_AddNumberToObject(settings, "duration-ms", cases[i].duration_ms);
        cJSON_AddNumberToObject(settings, "warmup-ms", cases[i].warmup_ms);
        if (cases[i].timeout_ms != 0)
            cJSON_AddNumberToObject(settings, "timeout-ms", cases[i].timeout_ms);
        requireConstructorSettings(settings, cases[i].accepted, 0, cases[i].expected);
    }
}

static void caseLargeTcpReceive(const speedtest_large_receive_t *test)
{
    twfSetCase("SpeedTestClient consumes a maximum DATA frame without retaining its body");
    speedtestclient_fixture_t fixture;
    line_t                   *line  = prepareReceiver(&fixture, test->verify, kSpeedTestClientModeTcp);
    speedtestclient_tstate_t *state = tunnelGetState(fixture.speed);
    speedtestclient_lstate_t *ls    = lineGetState(line, fixture.speed);
    state->payload_size             = kTestDataBodySize;
    lineRef(line);

    sbuf_t *header = speedtestBuffer(line, kSpeedTestClientFrameHeaderSize);
    speedtestclientWriteHeader(sbufGetMutablePtr(header),
                               kSpeedTestClientFrameData,
                               kSpeedTestClientFlagDownload | kSpeedTestClientFlagTcp,
                               0,
                               kTestDataBodySize,
                               0,
                               1,
                               0,
                               0);
    tunnelPrevDownstreamPayload(fixture.next, line, header);
    const bool     complete = test->length == kTestDataBodySize;
    const uint32_t seed     = speedtestSeed(0, 0, true);
    uint32_t       offset   = 0;
    for (;;)
    {
        twfRequire(lineIsAlive(line) && tunnelInputBytes(fixture.speed, line, false) == 0 &&
                       ! lineInputCost(line, false).charge,
                   "SpeedTestClient retained consumed input");
        twfRequireNoLeakedBuffers();
        if (offset == kTestDataBodySize)
            break;
        twfRequire(ls->receive.payload_len == kTestDataBodySize && ls->receive.offset == offset &&
                       ls->receiver.bytes == 0 && ls->receiver.packets == 0 && ls->expected_recv_sequence == 0 &&
                       ls->receiver.validation_errors == 0 && ls->receiver.valid_packets == 0 &&
                       ls->last_transit_us == 0,
                   "SpeedTestClient counted partial DATA or lost its receive offset");
        if (offset == test->length)
            break;
        sbuf_t *piece = largeDataPiece(line, test, seed, offset);
        offset += (uint32_t) sbufGetLength(piece);
        tunnelPrevDownstreamPayload(fixture.next, line, piece);
    }
    if (complete)
        twfRequire(ls->receive.payload_len == 0 && ls->receiver.packets == 1 &&
                       ls->receiver.bytes == kTestDataBodySize && ls->expected_recv_sequence == 1 &&
                       ls->receiver.valid_packets == (test->verify && ! test->corrupt_boundary) &&
                       ls->receiver.validation_errors == (test->verify && test->corrupt_boundary) &&
                       ls->last_transit_us != 0 && ls->receiver.jitter_us == 0,
                   "SpeedTestClient did not account for exactly one complete frame");
    tunnelCloseFrom(fixture.next, line);
    twfRequire(! lineIsAlive(line) && line->aborting == ! complete && state->failed_streams == 1 &&
                   state->aggregate_receiver.bytes == (complete ? kTestDataBodySize : 0),
               "SpeedTestClient accepted truncated DATA or changed the final measurement");
    lineUnref(line);
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

int main(void)
{
    testSpliceInventoryInitialize(kSpeedTestClientFrameHeaderSize);
    caseConstructorInputRequirement();
    caseConstructorBandwidthBounds();
    caseConstructorTimeoutBounds();
    caseLargeUpload(kResumeBeforeCapacity);
    caseLargeUpload(kCapacityBeforeResume);
    caseLargeUpload(kRejectContinuation);
    for (size_t i = 0; i < ARRAY_SIZE(large_receives); ++i)
        caseLargeTcpReceive(&large_receives[i]);
    caseDataBurst(false);
    caseDataBurst(true);
    casePacingCounterBeyondMultiplyRange(8000000, false);
    casePacingCounterBeyondMultiplyRange(1, true);
    caseParallelStreamCompletion();
    caseAbortedStreamFailsOnce();
    caseWorkerStopDrainsOnlyItsPublishedSlots();
    caseRequiredStartupFailuresPropagateStartupStatus();
    caseAcceptedQueuedTimerAdmissionClosureUsesCleanup();
    caseStartupStopsAfterSendAdmissionClosesLine();
    caseFinishDuringInitSkipsHello(false);
    caseFinishDuringInitSkipsHello(true);
    casePauseDuringInitDefersHelloAndMeasurement();
    caseAckDuringHello(false);
    caseAckDuringHello(true);
    caseAckWithPausedHello(false);
    caseAckWithPausedHello(true);
    caseRepeatedEstPreservesUdpRetrySchedule();
    caseReportRejectionClosesOwnedLine();
    caseAcceptedReportCancellationLeavesOwnerDrainSafe();
    caseFragmentedReceiverFrames(false, false);
    caseFragmentedReceiverFrames(true, false);
    caseDatagramReceiverVerification(false);
    caseDatagramReceiverVerification(true);
    caseMalformedReceiverLengthClosesLine(false);
    for (size_t i = 0; i < ARRAY_SIZE(bad_tcp_frames); ++i)
        caseBadTcpDownload(&bad_tcp_frames[i]);
    caseTerminalFrameStopsParser(false, kCleanDownload);
    caseTerminalFrameStopsParser(false, kSplitReport);
    caseTerminalFrameStopsParser(false, kMissingReportBody);
    caseTerminalFrameStopsParser(false, kEarlyReport);
    caseTerminalFrameStopsParser(false, kDataAfterEnd);
    caseTerminalFrameStopsParser(false, kDuplicateEnd);
    caseTerminalFrameStopsParser(false, kTrailingByte);
    caseTerminalFrameStopsParser(false, kQueuedByte);
    caseTerminalFrameStopsParser(false, kQueuedPause);
    caseTerminalFrameStopsParser(false, kServerError);
#if WW_HAVE_SPLICE
    caseFragmentedReceiverFrames(false, true);
    caseFragmentedReceiverFrames(true, true);
    caseMalformedReceiverLengthClosesLine(true);
    caseTerminalFrameStopsParser(true, kCleanDownload);
    caseTerminalFrameStopsParser(true, kSplitReport);
    caseTerminalFrameStopsParser(true, kMissingReportBody);
    caseTerminalFrameStopsParser(true, kTrailingByte);
    caseTerminalFrameStopsParser(true, kServerError);
#endif
    puts("SpeedTestClient orderly shutdown tests passed");
    return 0;
}
