/*
 * Covers: line task scheduling.
 * Cases: testShutdownContext, testSuccessfulSubmissions, testSynchronousRefusals,
 * testLineDeathNullAndBufferedSettlement, testParticipantRetirement, testCancellationInTaskBatch,
 * testTransparentParticipant, testQuiescenceSettlement, testTeardownSettlement, testTaskDuringBacklog,
 * testTimerInstallAdmissionBoundary, testPendingTimerLoopDestruction, testDatagramTask, testCachedResult CTest:
 * waterwall.line_task_scheduling_unit
 */
/* Focused contract coverage for the four canonical line-task schedulers. */

#include "fixtures/dispatch_timers.h"
#include "fixtures/failure/buffer_disposal_probe.h"
#include "fixtures/managed_lines.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "ev_memory.h"
#include "global_state.h"
#include "master_pool.h"
#include "tunnel_dispatch.h"
#include "tunnel_progress.h"
#include "wloop_internal.h"
#include "worker.h"
#include "worker_messages.h"
#include "wwapi.h"

static thread_local time_t wall_clock_offset_seconds;

int __real_gettimeofday(struct timeval *value, void *zone);
int __wrap_gettimeofday(struct timeval *value, void *zone);
int __wrap_gettimeofday(struct timeval *value, void *zone)
{
    int result = __real_gettimeofday(value, zone);
    if (result == 0)
    {
        value->tv_sec += wall_clock_offset_seconds;
    }
    return result;
}

typedef struct line_task_probe_s
{
    atomic_uint   tasks;
    atomic_uint   cancellations;
    atomic_int    reason;
    atomic_int    callback_wid;
    atomic_uint   callback_refcount;
    atomic_uint   buffer_releases;
    atomic_bool   buffer_was_live_during_cancel;
    atomic_ullong task_time_us;
    uint32_t      expected_cancel_refcount;
    bool          destroy_line_during_cancel;
} line_task_probe_t;

typedef struct tracked_buffer_lifetime_s
{

    line_task_probe_t *probe;
} tracked_buffer_lifetime_t;

typedef struct line_task_test_env_s
{
    tunnel_chain_t *chain;
    size_t          message_records_baseline;
    uint32_t        timer_count_baseline;
} line_task_test_env_t;

typedef struct line_live_gate_s
{
    wmutex_t mutex;
    line_t  *line;
    bool     open;
} line_live_gate_t;

typedef enum foreign_submit_kind_e
{
    kForeignSubmitImmediate = 0,
    kForeignSubmitDelayed,
    kForeignSubmitBufferedImmediate,
    kForeignSubmitBufferedDelayed
} foreign_submit_kind_e;

typedef struct foreign_submit_s
{
    line_live_gate_t         *gate;
    line_task_probe_t        *probe;
    tunnel_t                 *tunnel;
    sbuf_t                   *buf;
    uint32_t                  delay_ms;
    foreign_submit_kind_e     kind;
    line_task_submit_result_e result;
} foreign_submit_t;

static const ww_lifecycle_context_t *testShutdownContext(void)
{
    static const ww_lifecycle_context_t context = {
        .scope        = kWwLifecycleProcessShutdown,
        .close_policy = kWwLifecycleCloseGraceful,
    };
    return &context;
}

static void teardownCurrentWorker(worker_t *worker)
{
    require(workerInstallApplicationQuiesceRequest(worker, testShutdownContext()) != kWorkerQuiesceRequestUnavailable,
            "failed to install worker-0 quiescence request");
    workerPerformQuiesce(worker, testShutdownContext());
    require(workerRequestDrain(worker), "failed to request worker-0 drain");
    workerPerformDrain(worker, testShutdownContext());
    require(workerRequestTeardown(worker), "failed to request worker-0 teardown");
    workerPerformTeardown(worker);
}

static void initTestGlobalState(uint32_t timeout)
{
    static char            log_off[]         = "OFF";
    ww_construction_data_t init_data         = {0};
    init_data.workers_count                  = 4;
    init_data.ram_profile                    = kRamProfileS2Memory;
    init_data.line_close_timeout_ms          = timeout;
    init_data.mtu_size                       = 1500;
    init_data.internal_logger_data.log_level = log_off;
    init_data.core_logger_data.log_level     = log_off;
    init_data.network_logger_data.log_level  = log_off;
    init_data.dns_logger_data.log_level      = log_off;

    require(wwStartupSucceeded(createGlobalState(init_data)), "failed to create line-task fixture global state");
    /* This thread pumps worker 0 directly instead of entering wloopRun(). */
    atomicStoreExplicit(&getWorkerLoop(0)->status, WLOOP_STATUS_RUNNING, memory_order_release);
}

static void shutdownTestGlobalState(void)
{
    for (wid_t wid = 1; wid < getWorkersCount(); ++wid)
    {
        require(workerExitJoin(getWorker(wid)), "failed to stop a line-task fixture worker");
    }

    if (workerGetLifecycle(getWorker(0)) < kWorkerLifecycleExited)
    {
        teardownCurrentWorker(getWorker(0));
    }
    destroyGlobalState();
}

typedef struct
{
    uint32_t    values[4];
    atomic_uint returned;
} timeout_probe_t;

static void observePublishedTimeout(void *worker, void *userdata, void *unused1, void *unused2)
{
    discard          unused1;
    discard          unused2;
    timeout_probe_t *probe = userdata;
    wid_t            wid   = getCurrentWorkerWID();
    require(getWorker(wid) == worker && wid < ARRAY_SIZE(probe->values), "unexpected timeout probe worker");
    probe->values[wid] = GSTATE.line_close_timeout_ms;
    atomicIncExplicit(&probe->returned, memory_order_acq_rel);
}

static void testPublishedTimeout(void)
{
    const uint32_t durations[] = {0, 1, 120000, 600001, UINT32_MAX};
    for (size_t i = 0; i < ARRAY_SIZE(durations); ++i)
    {
        initTestGlobalState(durations[i]);
        timeout_probe_t probe = {0};
        for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
            require(sendWorkerMessageForceQueueWithCleanup(wid, observePublishedTimeout, NULL, &probe, NULL, NULL) ==
                        kWorkerMessageSubmitAccepted,
                    "timeout probe refused");
        atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);
        const uint64_t end = getHRTimeUs() + 5000000;
        while (atomicLoadExplicit(&probe.returned, memory_order_acquire) < getWorkersCount())
        {
            require(getHRTimeUs() < end && wloopProcessEvents(getWorkerLoop(0), 1) >= 0,
                    "worker missed timeout publication");
        }
        for (size_t j = 0; j < ARRAY_SIZE(probe.values); ++j)
            require(probe.values[j] == (durations[i] ? durations[i] : 90000),
                    "worker did not see the resolved duration");
        shutdownTestGlobalState();
    }
}

static void lineTaskEnvSetup(line_task_test_env_t *env)
{
    memoryZero(env, sizeof(*env));
    initTestGlobalState(0);
    env->chain = tunnelchainCreate(getWorkersCount());
    require(env->chain != NULL, "failed to create line-task test chain");
    tunnelchainFinalize(env->chain);
    require(env->chain->finalized, "failed to finalize line-task test chain");
    env->message_records_baseline = masterpoolGetCheckedOut(GSTATE.masterpool_messages);
    env->timer_count_baseline     = wloopNTimers(getWorkerLoop(0));
}

static void lineTaskEnvTeardown(line_task_test_env_t *env)
{
    require(masterpoolGetCheckedOut(GSTATE.masterpool_messages) == env->message_records_baseline,
            "line-task fixture retained a pooled scheduling record");
    require(twfComponentTimers(getWorkerLoop(0)) == env->timer_count_baseline,
            "line-task fixture retained an event timer");
    tunnelchainDestroy(env->chain);
    env->chain = NULL;
    shutdownTestGlobalState();
}

static line_t *createLine(const line_task_test_env_t *env, wid_t wid)
{
    return wid == 0 ? lineCreate(env->chain, 0) : lineCreateForWorker(0, env->chain, wid);
}

static void probeReset(line_task_probe_t *probe)
{
    memoryZero(probe, sizeof(*probe));
    atomic_init(&probe->tasks, 0);
    atomic_init(&probe->cancellations, 0);
    atomic_init(&probe->reason, -1);
    atomic_init(&probe->callback_wid, -2);
    atomic_init(&probe->callback_refcount, 0);
    atomic_init(&probe->buffer_releases, 0);
    atomic_init(&probe->buffer_was_live_during_cancel, false);
    atomic_init(&probe->task_time_us, 0);
    probe->expected_cancel_refcount = 2;
}

static tunnel_t *probeTunnelCreate(line_task_probe_t *probe)
{
    tunnel_t *t = tunnelCreate(NULL, sizeof(line_task_probe_t *), 0);
    require(t != NULL, "failed to create line-task probe tunnel");
    *(line_task_probe_t **) tunnelGetState(t) = probe;
    return t;
}

static sbuf_t *createTrackedBuffer(line_task_probe_t *probe, tracked_buffer_lifetime_t *lifetime)
{
    *lifetime = (tracked_buffer_lifetime_t) {
        .probe = probe,
    };

    sbuf_t *buf = sbufCreate(64);
    require(buf != NULL, "failed to allocate a tracked line-task buffer");
    sbufSetLength(buf, 16);
    watchBufferDisposal(buf, &lifetime->probe->buffer_releases);
    return buf;
}

static sbuf_t *createTrackedPooledBuffer(line_t *line, line_task_probe_t *probe, tracked_buffer_lifetime_t *lifetime)
{
    *lifetime = (tracked_buffer_lifetime_t) {
        .probe = probe,
    };

    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 16);
    watchBufferDisposal(buf, &lifetime->probe->buffer_releases);
    return buf;
}

static sbuf_t *reacquireTrackedPooledBuffer(line_t *line, sbuf_t *expected)
{
    buffer_pool_t *pool           = lineGetBufferPool(line);
    const bool     use_large_tier = bufferpoolGetSmallBufferSize(pool) == bufferpoolGetLargeBufferSize(pool) &&
                                bufferpoolGetSmallBufferPadding(pool) == bufferpoolGetLargeBufferPadding(pool);
    sbuf_t *intervening[64];
    size_t  intervening_count = 0;

    while (intervening_count < ARRAY_SIZE(intervening))
    {
        sbuf_t *candidate = use_large_tier ? bufferpoolGetLargeBuffer(pool) : bufferpoolGetSmallBuffer(pool);
        if (candidate == expected)
        {
            while (intervening_count > 0)
            {
                bufferpoolReuseBuffer(pool, intervening[--intervening_count]);
            }
            return candidate;
        }
        intervening[intervening_count++] = candidate;
    }

    require(false, "owner-pool buffer was not available for pointer-identical reacquisition");
    return NULL;
}

static line_task_probe_t *taskProbe(tunnel_t *t)
{
    require(t != NULL, "line-task callback received no probe tunnel");
    return *(line_task_probe_t **) tunnelGetState(t);
}

static void probeTask(tunnel_t *t, line_t *line)
{
    line_task_probe_t *probe = taskProbe(t);
    require(lineIsOnCurrentWorker(line), "line task ran outside its owner worker");
    if (line->creator)
        require(! tunnelDispatchCanStartRoot(line), "registered task ran outside the dispatcher");
    atomicStoreExplicit(&probe->callback_wid, (int) lineGetWID(line), memory_order_relaxed);
    atomicStoreExplicit(
        &probe->task_time_us, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(line))), memory_order_relaxed);
    atomicAddExplicit(&probe->tasks, 1, memory_order_release);
}

static void probeTaskWithBuf(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    probeTask(t, line);
    sbufDestroy(buf);
}

static void probeTaskWithoutPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    require(buf == NULL, "buffered task received a stale payload");
    probeTask(t, line);
}

static void probeCancellation(tunnel_t *t, line_t *line, line_task_cancel_reason_e reason)
{
    line_task_probe_t *probe = taskProbe(t);

    atomicStoreExplicit(&probe->reason, (int) reason, memory_order_relaxed);
    atomicStoreExplicit(&probe->callback_wid, workerWIDForLog(getWID()), memory_order_relaxed);
    atomicStoreExplicit(&probe->callback_refcount, atomicLoadU32Relaxed(&line->allocation_refs), memory_order_relaxed);
    atomicStoreExplicit(
        &probe->buffer_was_live_during_cancel, atomicLoadRelaxed(&probe->buffer_releases) == 0, memory_order_relaxed);
    atomicAddExplicit(&probe->cancellations, 1, memory_order_release);

    // Only the two exclusive, synchronous rejection cases request raw disposal.
    if (probe->destroy_line_during_cancel)
    {
        lineReleaseUnregistered(line);
    }
}

static unsigned int probeTerminalCount(const line_task_probe_t *probe)
{
    return (unsigned int) atomicLoadExplicit((atomic_uint *) &probe->tasks, memory_order_acquire) +
           (unsigned int) atomicLoadExplicit((atomic_uint *) &probe->cancellations, memory_order_acquire);
}

static void pumpOwnerUntilTerminal(line_task_probe_t *probe, const char *message)
{
    for (uint32_t attempt = 0; attempt < 5000U; ++attempt)
    {
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        if (probeTerminalCount(probe) == 1)
        {
            return;
        }
        wwSleepMS(1);
    }
    require(false, message);
}

static void requireTaskDisposition(const line_task_probe_t *probe, const char *message)
{
    require(probeTerminalCount(probe) == 1, message);
    require(atomicLoadRelaxed((atomic_uint *) &probe->tasks) == 1, "task did not execute exactly once");
    require(atomicLoadRelaxed((atomic_uint *) &probe->cancellations) == 0, "successful task also ran cancellation");
    require(atomicLoadRelaxed((atomic_int *) &probe->callback_wid) == 0, "task ran on the wrong worker");
}

static void requireCancelDisposition(const line_task_probe_t *probe, line_task_cancel_reason_e reason,
                                     const char *message)
{
    require(probeTerminalCount(probe) == 1, message);
    require(atomicLoadRelaxed((atomic_uint *) &probe->tasks) == 0, "cancelled task still executed");
    require(atomicLoadRelaxed((atomic_uint *) &probe->cancellations) == 1, "cancellation did not execute exactly once");
    require(atomicLoadRelaxed((atomic_int *) &probe->reason) == (int) reason, "cancellation reason was imprecise");
    require(atomicLoadRelaxed((atomic_uint *) &probe->callback_refcount) == probe->expected_cancel_refcount,
            "cancellation did not retain exactly the expected scheduler line reference");
}

static void requirePoolBaseline(const line_task_test_env_t *env, const char *message)
{
    require(masterpoolGetCheckedOut(GSTATE.masterpool_messages) == env->message_records_baseline, message);
    if (getWorker(0)->loop != NULL)
    {
        require(twfComponentTimers(getWorker(0)->loop) == env->timer_count_baseline,
                "line-task settlement retained an event timer");
    }
}

static void liveGateInit(line_live_gate_t *gate, line_t *line)
{
    mutexInit(&gate->mutex);
    gate->line = line;
    gate->open = true;
}

static void liveGateDestroy(line_live_gate_t *gate)
{
    mutexLock(&gate->mutex);
    gate->open   = false;
    line_t *line = gate->line;
    gate->line   = NULL;
    if (line != NULL && lineIsAlive(line))
    {
        lineReleaseUnregistered(line);
    }
    mutexUnlock(&gate->mutex);
    mutexDestroy(&gate->mutex);
}

static WTHREAD_ROUTINE(foreignSubmitRoutine)
{
    foreign_submit_t *submission = userdata;
    require(getWID() == kInvalidWID, "foreign line-task submitter inherited a worker identity");

    mutexLock(&submission->gate->mutex);
    require(submission->gate->open && submission->gate->line != NULL,
            "foreign submitter did not hold a synchronized live-line gate");
    line_t *line = submission->gate->line;
    lineRetainAllocation(line);

    if (submission->kind == kForeignSubmitBufferedDelayed)
    {
        submission->result = lineScheduleDelayedTaskWithBuf(
            line, probeTaskWithBuf, submission->delay_ms, submission->tunnel, submission->buf, probeCancellation);
    }
    else if (submission->kind == kForeignSubmitDelayed)
    {
        submission->result =
            lineScheduleDelayedTask(line, probeTask, submission->delay_ms, submission->tunnel, probeCancellation);
    }
    else if (submission->kind == kForeignSubmitBufferedImmediate)
    {
        submission->result =
            lineScheduleTaskWithBuf(line, probeTaskWithBuf, submission->tunnel, submission->buf, probeCancellation);
    }
    else
    {
        submission->result = lineScheduleTask(line, probeTask, submission->tunnel, probeCancellation);
    }

    lineUnref(line);
    mutexUnlock(&submission->gate->mutex);
    return 0;
}

void workerMessageEnqueueTestSeam(worker_t *worker, worker_message_enqueue_test_stage_e stage)
{
    discard worker;
    discard stage;
}

void workerMessageTimedDispatchTestSeam(worker_t *worker)
{
    discard worker;
}

static void testSuccessfulSubmissions(line_task_test_env_t *env)
{
    line_task_probe_t probe;
    line_t           *line;
    tunnel_t         *probe_tunnel = probeTunnelCreate(&probe);

    probeReset(&probe);
    line = createLine(env, 0);
    require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitAcceptedAsync,
            "owner immediate task did not report AcceptedAsync");
    require(probeTerminalCount(&probe) == 0, "owner immediate task executed inline");
    pumpOwnerUntilTerminal(&probe, "owner immediate task did not execute");
    requireTaskDisposition(&probe, "owner immediate task violated task XOR cancellation");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "owner immediate task leaked a scheduling record");

    probeReset(&probe);
    tracked_buffer_lifetime_t success_lifetime;
    sbuf_t                   *success_buf = createTrackedBuffer(&probe, &success_lifetime);
    line                                  = createLine(env, 0);
    require(lineScheduleTaskWithBuf(line, probeTaskWithBuf, probe_tunnel, success_buf, probeCancellation) ==
                kLineTaskSubmitAcceptedAsync,
            "owner buffered task did not report AcceptedAsync");
    pumpOwnerUntilTerminal(&probe, "owner buffered task did not execute");
    requireTaskDisposition(&probe, "owner buffered task violated task XOR cancellation");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "executed buffered task did not take and settle ownership exactly once");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "owner buffered task leaked a scheduling record");

    // The chosen API determines the callback signature even for a null argument.
    probeReset(&probe);
    line = createLine(env, 0);
    require(lineScheduleTaskWithBuf(line, probeTaskWithoutPayload, probe_tunnel, NULL, probeCancellation) ==
                kLineTaskSubmitAcceptedAsync,
            "buffered task with a null argument was refused");
    pumpOwnerUntilTerminal(&probe, "buffered task with a null argument did not run");
    requireTaskDisposition(&probe, "null argument changed the task's disposition");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "buffered task with a null argument leaked a scheduling record");

    probeReset(&probe);
    line = createLine(env, 0);
    require(lineScheduleDelayedTask(line, probeTask, 0, probe_tunnel, probeCancellation) ==
                kLineTaskSubmitAcceptedAsync,
            "owner delayed-zero task did not report AcceptedAsync");
    require(probeTerminalCount(&probe) == 0, "delayed-zero task executed inline");
    pumpOwnerUntilTerminal(&probe, "delayed-zero task did not run on a later iteration");
    requireTaskDisposition(&probe, "delayed-zero task violated task XOR cancellation");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "delayed-zero task leaked a scheduling record");

    probeReset(&probe);
    line                 = createLine(env, 0);
    const uint32_t delay = 10;
    const uint64_t start = getHRTimeUs();
    require(lineScheduleDelayedTask(line, probeTask, delay, probe_tunnel, probeCancellation) ==
                kLineTaskSubmitTimerArmed,
            "owner positive delay did not report TimerArmed");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(probeTerminalCount(&probe) == 0, "positive-delay task ran before its minimum delay");
    wall_clock_offset_seconds = -600;
    pumpOwnerUntilTerminal(&probe, "a backward wall-clock step postponed the monotonic line task");
    wall_clock_offset_seconds = 0;
    requireTaskDisposition(&probe, "owner positive-delay task violated task XOR cancellation");
    require(atomicLoadRelaxed(&probe.task_time_us) >= start + ((uint64_t) delay * 1000ULL),
            "positive-delay task ran before its true deadline");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "owner positive-delay task leaked pooled records");

    probeReset(&probe);
    line_live_gate_t gate;
    line = createLine(env, 0);
    liveGateInit(&gate, line);
    foreign_submit_t submission = {
        .gate   = &gate,
        .probe  = &probe,
        .tunnel = probe_tunnel,
        .kind   = kForeignSubmitImmediate,
    };
    wthread_t poster;
    require(threadCreate(&poster, foreignSubmitRoutine, &submission) == kWThreadErrorNone,
            "failed to start foreign immediate submitter");
    require(threadJoin(poster) == 0, "failed to join foreign immediate submitter");
    require(submission.result == kLineTaskSubmitAcceptedAsync, "foreign immediate task did not report AcceptedAsync");
    pumpOwnerUntilTerminal(&probe, "foreign immediate task did not execute");
    requireTaskDisposition(&probe, "foreign immediate task violated task XOR cancellation");
    liveGateDestroy(&gate);
    requirePoolBaseline(env, "foreign immediate task leaked a scheduling record");

    probeReset(&probe);
    line = createLine(env, 0);
    liveGateInit(&gate, line);
    submission = (foreign_submit_t) {
        .gate     = &gate,
        .probe    = &probe,
        .tunnel   = probe_tunnel,
        .delay_ms = 5,
        .kind     = kForeignSubmitDelayed,
    };
    require(threadCreate(&poster, foreignSubmitRoutine, &submission) == kWThreadErrorNone,
            "failed to start foreign delayed submitter");
    require(threadJoin(poster) == 0, "failed to join foreign delayed submitter");
    require(submission.result == kLineTaskSubmitAcceptedAsync,
            "foreign delayed task falsely claimed a synchronously armed timer");
    pumpOwnerUntilTerminal(&probe, "foreign delayed task did not execute");
    requireTaskDisposition(&probe, "foreign delayed task violated task XOR cancellation");
    liveGateDestroy(&gate);
    requirePoolBaseline(env, "foreign delayed task leaked pooled records");
    tunnelDestroy(probe_tunnel);
}

static void testSynchronousRefusals(line_task_test_env_t *env)
{
    line_task_probe_t probe;
    tunnel_t         *probe_tunnel = probeTunnelCreate(&probe);

    probeReset(&probe);
    line_t *line = createLine(env, kInvalidWID);
    require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitRejectedSettled,
            "unavailable target did not report RejectedSettled");
    requireCancelDisposition(
        &probe, kLineTaskCancelTargetUnavailable, "unavailable target violated task XOR cancellation");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "unavailable-target refusal leaked a scheduling record");

    probeReset(&probe);
    line = createLine(env, 1);
    workerMessagesCloseAdmission(getWorker(1));
    require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitRejectedSettled,
            "closed admission did not report RejectedSettled");
    requireCancelDisposition(&probe, kLineTaskCancelAdmissionClosed, "closed admission violated task XOR cancellation");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "admission refusal leaked a scheduling record");

    const worker_message_enqueue_test_failure_e failures[] = {
        kWorkerMessageEnqueueFailWakeupPost,
    };
    for (size_t i = 0; i < ARRAY_SIZE(failures); ++i)
    {
        probeReset(&probe);
        line = createLine(env, 0);
        workerMessagesEnqueueTestSetFailure(failures[i]);
        require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitRejectedSettled,
                "enqueue failure did not report RejectedSettled");
        requireCancelDisposition(
            &probe, kLineTaskCancelEnqueueFailure, "enqueue failure violated task XOR cancellation");
        lineReleaseUnregistered(line);
        requirePoolBaseline(env, "enqueue refusal leaked a scheduling record");
    }
    tunnelDestroy(probe_tunnel);
}

static void testLineDeathNullAndBufferedSettlement(line_task_test_env_t *env)
{
    line_task_probe_t probe;
    line_t           *line;
    tunnel_t         *probe_tunnel = probeTunnelCreate(&probe);

    probeReset(&probe);
    line = createLine(env, 0);
    lineRef(line);
    require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitAcceptedAsync,
            "line-death immediate task was not admitted");
    lineReleaseUnregistered(line);
    pumpOwnerUntilTerminal(&probe, "dead immediate line did not cancel its task");
    requireCancelDisposition(&probe, kLineTaskCancelLineDead, "dead immediate line violated task XOR cancellation");
    lineUnref(line);
    requirePoolBaseline(env, "dead immediate task leaked a scheduling record");

    probeReset(&probe);
    line = createLine(env, 0);
    lineRef(line);
    require(lineScheduleDelayedTask(line, probeTask, 5, probe_tunnel, probeCancellation) == kLineTaskSubmitTimerArmed,
            "line-death delayed task was not armed");
    lineReleaseUnregistered(line);
    pumpOwnerUntilTerminal(&probe, "dead delayed line did not cancel its task");
    requireCancelDisposition(&probe, kLineTaskCancelLineDead, "dead delayed line violated task XOR cancellation");
    lineUnref(line);
    requirePoolBaseline(env, "dead delayed task leaked pooled records");

    probeReset(&probe);
    tracked_buffer_lifetime_t dead_immediate_lifetime;
    line                   = createLine(env, 0);
    sbuf_t *dead_immediate = createTrackedPooledBuffer(line, &probe, &dead_immediate_lifetime);
    lineRef(line);
    require(lineScheduleTaskWithBuf(line, probeTaskWithBuf, probe_tunnel, dead_immediate, probeCancellation) ==
                kLineTaskSubmitAcceptedAsync,
            "buffered immediate line-death task was not admitted");
    lineReleaseUnregistered(line);
    pumpOwnerUntilTerminal(&probe, "dead buffered immediate line did not cancel its task");
    requireCancelDisposition(
        &probe, kLineTaskCancelLineDead, "dead buffered immediate line violated task XOR cancellation");
    require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel),
            "dead buffered immediate task released its buffer before notification");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "dead buffered immediate task did not release its buffer exactly once");
    sbuf_t *reacquired = reacquireTrackedPooledBuffer(line, dead_immediate);
    require(reacquired == dead_immediate, "dead buffered immediate task did not recycle its owner-pool buffer");
    lineReuseBuffer(line, reacquired);
    lineUnref(line);
    requirePoolBaseline(env, "dead buffered immediate task leaked scheduler state");

    probeReset(&probe);
    tracked_buffer_lifetime_t dead_delayed_lifetime;
    line                 = createLine(env, 0);
    sbuf_t *dead_delayed = createTrackedPooledBuffer(line, &probe, &dead_delayed_lifetime);
    lineRef(line);
    require(lineScheduleDelayedTaskWithBuf(line, probeTaskWithBuf, 5, probe_tunnel, dead_delayed, probeCancellation) ==
                kLineTaskSubmitTimerArmed,
            "buffered delayed line-death task was not armed");
    lineReleaseUnregistered(line);
    pumpOwnerUntilTerminal(&probe, "dead buffered delayed line did not cancel its task");
    requireCancelDisposition(
        &probe, kLineTaskCancelLineDead, "dead buffered delayed line violated task XOR cancellation");
    require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel),
            "dead buffered delayed task released its buffer before notification");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "dead buffered delayed task did not release its buffer exactly once");
    reacquired = reacquireTrackedPooledBuffer(line, dead_delayed);
    require(reacquired == dead_delayed, "dead buffered delayed task did not recycle its owner-pool buffer");
    lineReuseBuffer(line, reacquired);
    lineUnref(line);
    requirePoolBaseline(env, "dead buffered delayed task leaked scheduler state");

    probeReset(&probe);
    tracked_buffer_lifetime_t null_lifetime;
    sbuf_t                   *null_buf = createTrackedBuffer(&probe, &null_lifetime);
    line                               = createLine(env, kInvalidWID);
    require(lineScheduleTaskWithBuf(line, probeTaskWithBuf, probe_tunnel, null_buf, NULL) ==
                kLineTaskSubmitRejectedSettled,
            "NULL-cancellation buffered refusal did not report RejectedSettled");
    require(atomicLoadRelaxed(&probe.tasks) == 0 && atomicLoadRelaxed(&probe.cancellations) == 0,
            "NULL cancellation unexpectedly notified user code");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "NULL-cancellation path did not settle its buffer exactly once");
    lineReleaseUnregistered(line);
    requirePoolBaseline(env, "NULL-cancellation buffered refusal leaked a scheduling record");

    probeReset(&probe);
    probe.expected_cancel_refcount = 3;
    tracked_buffer_lifetime_t foreign_lifetime;
    sbuf_t                   *foreign_buf = createTrackedBuffer(&probe, &foreign_lifetime);
    line                                  = createLine(env, kInvalidWID);
    line_live_gate_t gate;
    liveGateInit(&gate, line);
    foreign_submit_t submission = {
        .gate   = &gate,
        .probe  = &probe,
        .tunnel = probe_tunnel,
        .buf    = foreign_buf,
        .kind   = kForeignSubmitBufferedImmediate,
    };
    wthread_t poster;
    require(threadCreate(&poster, foreignSubmitRoutine, &submission) == kWThreadErrorNone,
            "failed to start foreign buffered-refusal submitter");
    require(threadJoin(poster) == 0, "failed to join foreign buffered-refusal submitter");
    require(submission.result == kLineTaskSubmitRejectedSettled,
            "foreign buffered refusal did not report RejectedSettled");
    requireCancelDisposition(
        &probe, kLineTaskCancelTargetUnavailable, "foreign buffered refusal violated task XOR cancellation");
    require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel),
            "foreign buffer settled before cancellation notification");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "foreign cancellation did not destroy its buffer exactly once");
    liveGateDestroy(&gate);
    requirePoolBaseline(env, "foreign buffered refusal leaked a scheduling record");

    probeReset(&probe);
    probe.expected_cancel_refcount   = 3;
    probe.destroy_line_during_cancel = true;
    line                             = createLine(env, kInvalidWID);
    lineRef(line);
    require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitRejectedSettled,
            "re-entrant cancellation did not report RejectedSettled");
    requireCancelDisposition(
        &probe, kLineTaskCancelTargetUnavailable, "re-entrant cancellation violated task XOR cancellation");
    require(! lineIsAlive(line), "re-entrant cancellation did not destroy the line");
    lineUnref(line);
    requirePoolBaseline(env, "re-entrant cancellation leaked a scheduling record");

    probeReset(&probe);
    probe.expected_cancel_refcount   = 3;
    probe.destroy_line_during_cancel = true;
    tracked_buffer_lifetime_t reentrant_lifetime;
    line                  = createLine(env, 0);
    sbuf_t *reentrant_buf = createTrackedPooledBuffer(line, &probe, &reentrant_lifetime);
    lineRef(line);
    workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
    require(lineScheduleTaskWithBuf(line, probeTaskWithBuf, probe_tunnel, reentrant_buf, probeCancellation) ==
                kLineTaskSubmitRejectedSettled,
            "buffered re-entrant cancellation was not settled synchronously");
    requireCancelDisposition(
        &probe, kLineTaskCancelEnqueueFailure, "buffered re-entrant cancellation violated task XOR cancellation");
    require(! lineIsAlive(line), "buffered re-entrant cancellation did not destroy the live line");
    require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel),
            "buffered re-entrant cancellation released the buffer before notification");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "buffered re-entrant cancellation did not settle its buffer exactly once");
    reacquired = reacquireTrackedPooledBuffer(line, reentrant_buf);
    require(reacquired == reentrant_buf, "buffered re-entrant cancellation did not recycle the owner buffer");
    lineReuseBuffer(line, reacquired);
    lineUnref(line);
    requirePoolBaseline(env, "buffered re-entrant cancellation leaked scheduler state");
    tunnelDestroy(probe_tunnel);
}

static void consumeTurn(tunnel_t *t, line_t *line)
{
    // Queue one full worker turn of controls ahead of Finish.
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, line);
}

static void finishLater(tunnel_t *t, line_t *line)
{
    consumeTurn(t, line);
    tunnelCloseFrom(t, line);
}

static void estLater(tunnel_t *t, line_t *line)
{
    consumeTurn(t, line);
    tunnelPrevDownstreamEst(t, line);
}

static void acceptWhileActive(tunnel_t *t, line_t *line)
{
    require(lineCanStartWork(line, t), "signal reached an inactive receiver");
}

static void acceptFinish(tunnel_t *t, line_t *line)
{
    require(lineIsAlive(line) && lineTunnelIsAttached(line, t), "missing Finish recipient");
}

static void unexpectedRelaySignal(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    require(false, "transparent relay ran a protocol handler");
}

static input_result_t unexpectedPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(line, buf);
    require(false, "a transparent relay originated a new payload");
    return kInputReady;
}

static line_t *createManagedLine(tunnel_t *owner, tunnel_t *relay, tunnel_t *peer, TunnelFlowRoutineInit init)
{
    if (relay != NULL)
    {
        tunnelBind(owner, relay);
        tunnelBind(relay, peer);
        relay->fnFinishU = unexpectedRelaySignal;
        relay->fnFinishD = unexpectedRelaySignal;
    }
    else
        tunnelBind(owner, peer);
    owner->fnEstD     = acceptWhileActive;
    owner->fnFinishD  = acceptFinish;
    peer->fnFinishU   = acceptFinish;
    peer->fnInitU     = init;
    tunnel_t *slots[] = {owner, peer, relay};
    discard   twfChainCreate(slots, relay ? 3 : 2, false);
    line_t   *line = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, line);
    return line;
}

static line_t *createBackloggedLine(tunnel_t *owner, tunnel_t *relay, tunnel_t *peer, TunnelFlowRoutineInit init)
{
    line_t *line = createManagedLine(owner, relay, peer, init);
    require(lineCanStartWork(line, owner) && lineRunnableEventCount(line) == 1 &&
                wloopDeferPending(&getWorker(0)->dispatch.wake),
            "expected one callback to span a loop turn");
    return line;
}

static void observeDatagram(tunnel_t *owner, line_t *line, sbuf_t *buf)
{
    routing_context_t *route = lineGetRoutingContext(line);
    require(route->local_listener_port == 9000 && route->peer_source_port == 9001 && route->src_ctx.port == 123 &&
                route->dest_ctx.port == 456 && route->src_ctx.domain_constant &&
                strcmp(route->src_ctx.domain, "a.test") == 0 && strcmp(route->dest_ctx.domain, "b.test") == 0,
            "delayed datagram lost its line context");
    probeTaskWithBuf(owner, line, buf);
    tunnelCloseFrom(owner, line);
}

static void testDatagramTask(line_task_test_env_t *env)
{
    for (unsigned i = 0; i < 3; ++i)
    {
        const bool        reject = i == 2;
        const uint32_t    delay  = i == 1 ? 1 : 0;
        line_task_probe_t probe;
        probeReset(&probe);
        tunnel_t          *owner    = probeTunnelCreate(&probe);
        tunnel_t          *peer     = probeTunnelCreate(&probe);
        line_t            *line     = createManagedLine(owner, NULL, peer, acceptWhileActive);
        routing_context_t *route    = lineGetRoutingContext(line);
        char               source[] = "a.test";
        addresscontextDomainSetConstMem(&route->src_ctx, source, sizeof(source) - 1);
        addresscontextDomainSetByString(&route->dest_ctx, "b.test");
        addresscontextSetTransportOffer(&route->dest_ctx, kAddressContextTransportUdp);
        route->src_ctx.port        = 123;
        route->dest_ctx.port       = 456;
        route->local_listener_port = 9000;
        route->peer_source_port    = 9001;
        tracked_buffer_lifetime_t lifetime;
        sbuf_t                   *buf = createTrackedPooledBuffer(line, &probe, &lifetime);
        if (reject)
            workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
        line_task_submit_result_e result =
            lineScheduleDelayedTaskWithBuf(line, observeDatagram, delay, owner, buf, probeCancellation);
        if (reject)
        {
            require(result == kLineTaskSubmitRejectedSettled, "expected synchronous task refusal");
            probe.expected_cancel_refcount = 3;
            requireCancelDisposition(&probe, kLineTaskCancelEnqueueFailure, "task cancellation lost ownership");
            tunnelCloseFrom(owner, line);
        }
        else
        {
            require(result == (delay == 0 ? kLineTaskSubmitAcceptedAsync : kLineTaskSubmitTimerArmed),
                    "datagram task admission failed");
            pumpOwnerUntilTerminal(&probe, "missing delayed datagram");
            requireTaskDisposition(&probe, "datagram settlement");
        }
        require(atomicLoadRelaxed(&probe.buffer_releases) == 1 && ! lineIsAlive(line) &&
                    atomicLoadU32Relaxed(&line->allocation_refs) == 1,
                "datagram task retained a buffer or line reference");
        twfReleaseObservedLine(line);
        twfChainDestroy(owner->chain);
        tunnelDestroy(peer);
        tunnelDestroy(owner);
        requirePoolBaseline(env, "datagram task retained a scheduling record");
    }
}

static void unexpectedDnsResult(tunnel_t *t, line_t *line, void *userdata, int status, const char *error,
                                const dns_resolved_addr_t *addrs, size_t count)
{
    discard t;
    discard line;
    discard userdata;
    discard status;
    discard error;
    discard addrs;
    discard count;
    require(false, "DNS callback ran after its participant retired");
}

static void observeCachedResult(tunnel_t *t, line_t *line, void *userdata, int status, const char *error,
                                const dns_resolved_addr_t *addrs, size_t count)
{
    discard error;
    require(userdata == taskProbe(t) && status == ARES_SUCCESS && count == 1 && addrs[0].ttl == 42,
            "deferred result lost its request or borrowed the provider's address");
    probeTask(t, line);
}

static void deliverCachedResult(tunnel_t *t, line_t *line)
{
    require(! tunnelDispatchCanStartRoot(line), "cache lookup ran outside a dispatcher frame");
    dns_resolved_addr_t address = {.family = AF_INET, .ttl = 42};
    lineDeliverDnsResult(line, t, observeCachedResult, taskProbe(t), ARES_SUCCESS, &address, 1);
    address.ttl = 0;
    require(! probeTerminalCount(taskProbe(t)), "cache hit reentered the requesting callback");
}

static void queueCachedResult(void *arg)
{
    line_t *line = arg;
    deliverCachedResult(line->creator, line);
}

static void declineCachedResult(void *arg)
{
    workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
    queueCachedResult(arg);
}

static void closeBeforeCachedResult(void *arg)
{
    line_t *line = arg;
    deliverCachedResult(line->creator, line);
    tunnelCloseFrom(line->creator, line);
}

static void testCachedResult(line_task_test_env_t *env)
{
    line_task_probe_t probe;
    probeReset(&probe);
    tunnel_t *owner = probeTunnelCreate(&probe);
    tunnel_t *peer  = probeTunnelCreate(&probe);
    line_t   *line  = createManagedLine(owner, NULL, peer, acceptWhileActive);
    require(lineScheduleTask(line, deliverCachedResult, owner, NULL) == kLineTaskSubmitAcceptedAsync,
            "could not schedule cache lookup");
    pumpOwnerUntilTerminal(&probe, "missing deferred DNS result");
    requireTaskDisposition(&probe, "cache hit did not run exactly once");
    probeReset(&probe);
    require(tunnelRunRoot(owner, line, closeBeforeCachedResult, line), "could not close during cache lookup");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(! lineIsAlive(line) && atomicLoadU32Relaxed(&line->allocation_refs) == 1 && ! probeTerminalCount(&probe),
            "a stale DNS answer ran after close or kept the line alive");
    twfReleaseObservedLine(line);
    line = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, line);
    require(tunnelRunRoot(owner, line, declineCachedResult, line), "could not enter second lookup");
    require(! lineIsAlive(line) && atomicLoadU32Relaxed(&line->allocation_refs) == 1 && ! probeTerminalCount(&probe),
            "refused DNS continuation lost the answer without failing or retained a line");
    twfReleaseObservedLine(line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(peer);
    tunnelDestroy(owner);
    requirePoolBaseline(env, "deferred DNS retained a scheduling record");
}

static void testParticipantRetirement(line_task_test_env_t *env, bool buffered)
{
    line_task_probe_t probe, active;
    probeReset(&probe);
    probeReset(&active);
    tunnel_t *owner = probeTunnelCreate(&active);
    tunnel_t *peer  = probeTunnelCreate(&probe);
    line_t   *line  = createBackloggedLine(owner, NULL, peer, finishLater);
    require(! lineCanStartWork(line, peer), "the peer retained its slot after local close");
    require(lineResolveDomainAsync(line, "127.0.0.1", unexpectedDnsResult, peer, NULL) == ARES_ECANCELLED,
            "retired peer started a new DNS lookup");
    require(lineScheduleTask(line, probeTask, owner, probeCancellation) == kLineTaskSubmitAcceptedAsync,
            "an attached participant could not schedule work");
    /* Creator, observer, deadline, queued Finish and the scheduler. */
    probe.expected_cancel_refcount = 5;
    tracked_buffer_lifetime_t lifetime;
    sbuf_t                   *buf = buffered ? createTrackedPooledBuffer(line, &probe, &lifetime) : NULL;
    line_task_submit_result_e result =
        buffered ? lineScheduleTaskWithBuf(line, probeTaskWithBuf, peer, buf, probeCancellation)
                 : lineScheduleTask(line, probeTask, peer, probeCancellation);
    require(result == kLineTaskSubmitAcceptedAsync, "scheduler refused a physically live line");
    pumpOwnerUntilTerminal(&probe, "task on retired peer was not settled");
    requireTaskDisposition(&active, "the owner lost its task before receiving Finish");
    requireCancelDisposition(&probe, kLineTaskCancelTunnelRetired, "retired peer admitted fresh work");
    if (buffered)
        require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel) &&
                    atomicLoadRelaxed(&probe.buffer_releases) == 1,
                "closing task buffer lifetime violated");
    require(! lineIsAlive(line) && atomicLoadU32Relaxed(&line->allocation_refs) == 1,
            "Finish did not settle on the owner turn");
    twfReleaseObservedLine(line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(peer);
    tunnelDestroy(owner);
    requirePoolBaseline(env, "closing task retained a scheduling record");
}

static input_result_t retireTaskPeer(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static void triggerTaskRetirement(tunnel_t *owner, line_t *line)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufAppendBytesInPlace(buf, "x", 1);
    tunnelNextUpstreamPayload(owner, line, buf);
    require(! lineCanStartWork(line, owner->next) && lineIsAlive(line) && lineRunnableEventCount(line) == 1,
            "first task did not leave the peer retired and owner Finish pending");
}

static void triggerTaskAbort(tunnel_t *owner, line_t *line)
{
    // The blocked peer must queue even one byte. The full allocation
    // plus record metadata exceeds the shared Payload charge limit.
    sbuf_t *buf = sbufCreate(kLinePayloadLimit);
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 0;
    tunnelNextUpstreamPayload(owner, line, buf);
    require(line->aborting && lineIsAlive(line) && lineTunnelIsAttached(line, owner->next) &&
                ! lineCanStartWork(line, owner->next),
            "overflow did not close admission before retiring the attached peer");
}

static void testCancellationInTaskBatch(line_task_test_env_t *env, line_task_cancel_reason_e reason)
{
    line_task_probe_t probe;
    probeReset(&probe);
    const bool aborting = reason == kLineTaskCancelLineAborting;
    tunnel_t  *owner    = probeTunnelCreate(&probe);
    tunnel_t  *peer     = probeTunnelCreate(&probe);
    peer->fnPayloadU    = retireTaskPeer;
    line_t *line        = createManagedLine(owner, NULL, peer, aborting ? tunnelHoldUpstreamInput : acceptWhileActive);
    tracked_buffer_lifetime_t lifetime;
    sbuf_t                   *buf = createTrackedPooledBuffer(line, &probe, &lifetime);

    // Observer, creator, queued Finish or abort and the second task. The first
    // scheduler hold is gone before cancellation in this same wake.
    probe.expected_cancel_refcount = aborting ? 4 : 5;
    const LineTaskFnNoBuf trigger  = aborting ? triggerTaskAbort : triggerTaskRetirement;
    require(lineScheduleTask(line, trigger, owner, NULL) == kLineTaskSubmitAcceptedAsync &&
                lineScheduleTaskWithBuf(line, probeTaskWithBuf, peer, buf, probeCancellation) ==
                    kLineTaskSubmitAcceptedAsync,
            "same-wake task pair refused");
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0, "could not service task pair");
    requireCancelDisposition(&probe, reason, "task missed cancellation on the live line");
    require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel) && atomicLoadRelaxed(&probe.buffer_releases) == 1 &&
                ! lineIsAlive(line),
            "same-wake cancellation lost its buffer or delayed cleanup");
    twfReleaseObservedLine(line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(peer);
    tunnelDestroy(owner);
    requirePoolBaseline(env, "retired peer retained a scheduling record");
}

typedef struct
{
    tunnel_drain_t drain;
    tunnel_t      *relay;
    line_t        *line;
    bool           ran;
} retained_output_t;

static void deferRelay(tunnel_t *relay, line_t *line)
{
    require(! lineCanStartWork(line, relay) && tunnelCanSend(relay, line, true), "deferred relay lost its open side");
    tunnelDeferFinish(relay, line);
}

static void completeOutput(void *context)
{
    retained_output_t *output = context;
    require(tunnelFinishIsDeferred(output->relay, output->line) && ! output->ran,
            "retained work entered after cleanup or more than once");
    output->ran = true;
    tunnelCompleteFinish(output->relay, output->line);
}

static void testDeferredParticipant(line_task_test_env_t *env, bool aborting)
{
    line_task_probe_t probe;
    probeReset(&probe);
    tunnel_t *owner                  = probeTunnelCreate(&probe);
    tunnel_t *relay                  = probeTunnelCreate(&probe);
    tunnel_t *peer                   = probeTunnelCreate(&probe);
    line_t   *line                   = createManagedLine(owner, relay, peer, acceptWhileActive);
    relay->fnFinishU                 = deferRelay;
    retained_output_t         output = {.relay = relay, .line = line};
    tracked_buffer_lifetime_t lifetime;
    sbuf_t                   *buf = createTrackedPooledBuffer(line, &probe, &lifetime);
    require(tunnelRetainDrain(relay, line, &output.drain) &&
                lineScheduleTaskWithBuf(line, probeTaskWithBuf, relay, buf, probeCancellation) ==
                    kLineTaskSubmitAcceptedAsync,
            "could not retain both callbacks before Finish");
    tunnelCloseFrom(owner, line);
    require(tunnelFinishIsDeferred(relay, line) && lineCanStartWork(line, peer) &&
                lineResolveDomainAsync(line, "127.0.0.1", unexpectedDnsResult, relay, NULL) == ARES_ECANCELLED,
            "Finish failed to isolate the deferred slot");
    if (aborting)
        tunnelFailLine(peer, line);
    // On Abort only the observer and scheduler remain. A deferred slot
    // still has the creator and closing item. Its drain uses the slot's lifetime.
    probe.expected_cancel_refcount = aborting ? 2 : 4;
    pumpOwnerUntilTerminal(&probe, "unrelated task did not settle on deferred Finish");
    requireCancelDisposition(&probe,
                             aborting ? kLineTaskCancelLineDead : kLineTaskCancelTunnelRetired,
                             "unrelated task entered a deferred slot");
    require(atomicLoadRelaxed(&probe.buffer_releases) == 1 && atomicLoadRelaxed(&probe.buffer_was_live_during_cancel),
            "unrelated task did not return its buffer after cancellation");
    require(tunnelRunDrain(&output.drain, completeOutput, &output) == ! aborting && output.ran == ! aborting &&
                ! tunnelRunDrain(&output.drain, completeOutput, &output) && ! lineIsAlive(line) &&
                atomicLoadU32Relaxed(&line->allocation_refs) == 1,
            "retained wake ran after cancellation or prevented reclamation");
    twfReleaseObservedLine(line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(peer);
    tunnelDestroy(relay);
    tunnelDestroy(owner);
    requirePoolBaseline(env, "deferred or canceled work retained scheduler state");
}

static void testTransparentParticipant(line_task_test_env_t *env, bool delayed)
{
    line_task_probe_t probe;
    probeReset(&probe);
    tunnel_t *owner   = probeTunnelCreate(&probe);
    tunnel_t *relay   = probeTunnelCreate(&probe);
    tunnel_t *peer    = probeTunnelCreate(&probe);
    line_t   *line    = createManagedLine(owner, relay, peer, acceptWhileActive);
    owner->fnPayloadD = unexpectedPayload;
    peer->fnPayloadU  = unexpectedPayload;
    relay->fnEstD     = unexpectedRelaySignal;
    tracked_buffer_lifetime_t lifetime;
    sbuf_t                   *buf = createTrackedPooledBuffer(line, &probe, &lifetime);
    if (delayed)
        require(lineScheduleDelayedTaskWithBuf(line, probeTaskWithBuf, 1, relay, buf, probeCancellation) ==
                    kLineTaskSubmitTimerArmed,
                "could not arm a task on the active relay");
    else
        require(lineScheduleTaskWithBuf(line, probeTaskWithBuf, relay, buf, probeCancellation) ==
                    kLineTaskSubmitAcceptedAsync,
                "could not queue a task on the active relay");

    tunnelMakeTransparent(relay, line);
    require(lineTunnelIsAttached(line, relay) && tunnelIsTransparentForLine(relay, line) &&
                ! lineCanStartWork(line, relay),
            "the relay must forward while protocol work is disabled");
    require(lineResolveDomainAsync(line, "127.0.0.1", unexpectedDnsResult, relay, NULL) == ARES_ECANCELLED,
            "transparent relay started a DNS lookup");
    probe.expected_cancel_refcount = 3; // Creator, observer and scheduler.
    pumpOwnerUntilTerminal(&probe, "task on a transparent relay did not settle");
    requireCancelDisposition(&probe, kLineTaskCancelTunnelRetired, "task ran after protocol cleanup");
    require(atomicLoadRelaxed(&probe.buffer_was_live_during_cancel) && atomicLoadRelaxed(&probe.buffer_releases) == 1,
            "stale task did not settle its buffer once");
    require(lineIsAlive(line) && atomicLoadU32Relaxed(&line->allocation_refs) == 2, "stale task retained the line");

    /* A real forwarding call from the peer remains valid. The old protocol
     * cannot manufacture new output after surrendering its state. */
    tunnelPrevDownstreamEst(peer, line);
    for (unsigned up = 0; up < 2; ++up)
    {
        atomicStoreRelaxed(&probe.buffer_releases, 0);
        buf = createTrackedPooledBuffer(line, &probe, &lifetime);
        (up ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(relay, line, buf);
        require(atomicLoadRelaxed(&probe.buffer_releases) == 1 && lineRunnableEventCount(line) == 0,
                "late protocol output retained a buffer or queued work");
    }
    tunnelCloseFrom(owner, line);
    require(! lineIsAlive(line) && atomicLoadU32Relaxed(&line->allocation_refs) == 1,
            "transparent relay blocked retirement after task cancellation");
    twfReleaseObservedLine(line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(peer);
    tunnelDestroy(relay);
    tunnelDestroy(owner);
    requirePoolBaseline(env, "stale relay task retained a scheduling record");
}

static void testTaskDuringBacklog(line_task_test_env_t *env)
{
    line_task_probe_t probe;
    probeReset(&probe);
    tunnel_t *owner = probeTunnelCreate(&probe);
    tunnel_t *peer  = probeTunnelCreate(&probe);
    line_t   *line  = createBackloggedLine(owner, NULL, peer, estLater);
    require(lineScheduleTask(line, probeTask, owner, probeCancellation) == kLineTaskSubmitAcceptedAsync,
            "could not schedule on a backlogged line");
    // Fill the control allowance, including the Est left by estLater.
    const size_t controls = kLineControlReserve / tunnelQueuedEventSize();
    for (size_t i = 1; i < controls; ++i)
        tunnelPrevDownstreamEst(peer, line);
    require(lineRunnableEventCount(line) == controls && lineCanStartWork(line, owner),
            "queued controls prevented independent work");
    pumpOwnerUntilTerminal(&probe, "task did not run during a dispatch backlog");
    requireTaskDisposition(&probe, "accepted task was canceled under load");
    for (size_t i = 0; i <= controls / kTunnelDispatchQuantum && lineRunnableEventCount(line); ++i)
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(lineIsAlive(line) && ! lineRunnableEventCount(line), "pending controls did not drain normally");
    tunnelCloseFrom(owner, line);
    twfReleaseObservedLine(line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(peer);
    tunnelDestroy(owner);
    requirePoolBaseline(env, "backlogged task retained a scheduling record");
}

static void testQuiescenceSettlement(void)
{
    line_task_test_env_t env;
    lineTaskEnvSetup(&env);

    line_task_probe_t queued_probe;
    line_task_probe_t armed_probe;
    line_task_probe_t buffered_probe;
    probeReset(&queued_probe);
    probeReset(&armed_probe);
    probeReset(&buffered_probe);
    tunnel_t *queued_tunnel   = probeTunnelCreate(&queued_probe);
    tunnel_t *armed_tunnel    = probeTunnelCreate(&armed_probe);
    tunnel_t *buffered_tunnel = probeTunnelCreate(&buffered_probe);

    line_t          *queued_line   = createLine(&env, 0);
    line_t          *armed_line    = createLine(&env, 0);
    line_t          *buffered_line = createLine(&env, 0);
    line_live_gate_t gate;
    liveGateInit(&gate, queued_line);

    foreign_submit_t submission = {
        .gate     = &gate,
        .probe    = &queued_probe,
        .tunnel   = queued_tunnel,
        .delay_ms = 60000,
        .kind     = kForeignSubmitDelayed,
    };
    wthread_t poster;
    require(threadCreate(&poster, foreignSubmitRoutine, &submission) == kWThreadErrorNone,
            "failed to start pre-quiescence foreign submitter");
    require(threadJoin(poster) == 0, "failed to join pre-quiescence foreign submitter");
    require(submission.result == kLineTaskSubmitAcceptedAsync,
            "pre-quiescence foreign setup was not accepted asynchronously");

    require(lineScheduleDelayedTask(armed_line, probeTask, 60000, armed_tunnel, probeCancellation) ==
                kLineTaskSubmitTimerArmed,
            "pre-quiescence owner timer was not armed");

    tracked_buffer_lifetime_t buffered_lifetime;
    sbuf_t *buffered_buf = createTrackedPooledBuffer(buffered_line, &buffered_probe, &buffered_lifetime);
    require(lineScheduleDelayedTaskWithBuf(
                buffered_line, probeTaskWithBuf, 60000, buffered_tunnel, buffered_buf, probeCancellation) ==
                kLineTaskSubmitTimerArmed,
            "pre-quiescence buffered owner timer was not armed");

    tunnel_t *relay        = probeTunnelCreate(&armed_probe);
    line_t   *closing_line = createBackloggedLine(armed_tunnel, relay, buffered_tunnel, finishLater);
    tunnelMakeTransparent(relay, closing_line);
    // The creator is still active with a queued Finish. Quiescence cancels
    // the copied answer before a worker message can attempt delivery.
    const uint32_t refs = atomicLoadU32Relaxed(&closing_line->allocation_refs);
    require(tunnelRunRoot(armed_tunnel, closing_line, queueCachedResult, closing_line) &&
                atomicLoadU32Relaxed(&closing_line->allocation_refs) == refs + 1,
            "queued DNS answer did not take its own reference");
    worker_t *worker = getWorker(0);
    require(workerInstallApplicationQuiesceRequest(worker, testShutdownContext()) != kWorkerQuiesceRequestUnavailable,
            "failed to request line-task quiescence");
    workerPerformQuiesce(worker, testShutdownContext());
    require(! atomicLoadRelaxed(&armed_probe.tasks) && atomicLoadU32Relaxed(&closing_line->allocation_refs) == refs,
            "quiescence delivered a queued DNS answer or leaked its reference");
    require(! wloopDeferPending(&worker->dispatch.wake) && lineIsAlive(closing_line) &&
                tunnelIsTransparentForLine(relay, closing_line) && lineRunnableEventCount(closing_line) == 1,
            "quiescence retained a wakeup or lost the pending line");

    requireCancelDisposition(
        &queued_probe, kLineTaskCancelQuiesced, "queued timer setup was not cancelled by quiescence");
    requireCancelDisposition(&armed_probe, kLineTaskCancelQuiesced, "armed timer was not cancelled by quiescence");
    requireCancelDisposition(
        &buffered_probe, kLineTaskCancelQuiesced, "buffered armed timer was not cancelled by quiescence");
    require(atomicLoadRelaxed(&buffered_probe.buffer_was_live_during_cancel),
            "quiescence released the buffered timer payload before notification");
    require(atomicLoadRelaxed(&buffered_probe.buffer_releases) == 1,
            "quiescence did not settle the buffered timer payload exactly once");
    sbuf_t *reacquired = reacquireTrackedPooledBuffer(buffered_line, buffered_buf);
    require(reacquired == buffered_buf, "quiescence did not recycle the buffered timer payload to its owner pool");
    lineReuseBuffer(buffered_line, reacquired);
    require(masterpoolGetCheckedOut(GSTATE.masterpool_messages) == env.message_records_baseline,
            "quiescence cancellation leaked pooled records");
    require(wloopNTimers(getWorkerLoop(0)) == 0, "quiescence retained a scheduler or component timer after settlement");

    liveGateDestroy(&gate);
    lineReleaseUnregistered(armed_line);
    lineReleaseUnregistered(buffered_line);
    require(workerRequestDrain(worker), "failed to request queued line drain");
    workerPerformDrain(worker, testShutdownContext());
    require(! lineIsAlive(closing_line) && atomicLoadU32Relaxed(&closing_line->allocation_refs) == 1 &&
                ! lineTunnelIsAttached(closing_line, relay) && lineRunnableEventCount(closing_line) == 0,
            "worker drain stranded a queued Finish");
    twfReleaseObservedLine(closing_line);
    twfChainDestroy(armed_tunnel->chain);
    tunnelDestroy(relay);
    tunnelDestroy(buffered_tunnel);
    tunnelDestroy(armed_tunnel);
    tunnelDestroy(queued_tunnel);
    tunnelchainDestroy(env.chain);
    env.chain = NULL;
    shutdownTestGlobalState();
}

static void testTeardownSettlement(bool delayed_buffer)
{
    line_task_test_env_t env;
    lineTaskEnvSetup(&env);

    line_task_probe_t probe;
    line_task_probe_t buffered_probe;
    probeReset(&probe);
    probeReset(&buffered_probe);
    tunnel_t *probe_tunnel    = probeTunnelCreate(&probe);
    tunnel_t *buffered_tunnel = probeTunnelCreate(&buffered_probe);
    line_t   *line            = createLine(&env, 0);
    line_t   *buffered_line   = createLine(&env, 0);
    require(lineScheduleTask(line, probeTask, probe_tunnel, probeCancellation) == kLineTaskSubmitAcceptedAsync,
            "teardown task was not admitted");

    const size_t              timer_records = masterpoolGetCheckedOut(GSTATE.masterpool_timers);
    tracked_buffer_lifetime_t buffered_lifetime;
    sbuf_t *buffered_buf = createTrackedPooledBuffer(buffered_line, &buffered_probe, &buffered_lifetime);
    if (delayed_buffer)
    {
        require(lineScheduleDelayedTaskWithBuf(
                    buffered_line, probeTaskWithBuf, 60000, buffered_tunnel, buffered_buf, probeCancellation) ==
                    kLineTaskSubmitTimerArmed,
                "buffered teardown timer was not armed");
        require(wloopNTimers(getWorkerLoop(0)) == env.timer_count_baseline + 1 &&
                    masterpoolGetCheckedOut(GSTATE.masterpool_timers) == timer_records + 1,
                "buffered teardown task did not install a pooled timer");
    }
    else
    {
        require(lineScheduleTaskWithBuf(
                    buffered_line, probeTaskWithBuf, buffered_tunnel, buffered_buf, probeCancellation) ==
                    kLineTaskSubmitAcceptedAsync,
                "buffered teardown task was not admitted");
    }

    worker_t               *worker = getWorker(0);
    wloop_t                *loop   = NULL;
    worker_message_queue_t *queue  = NULL;
    workerMessagesCloseAdmissionAndDetach(worker, &loop, &queue);
    workerMessagesCleanupPendingDetached(queue, kWorkerMessageCancelTeardown);

    requireCancelDisposition(
        &probe, kLineTaskCancelTeardown, "detached queue teardown did not report precise cancellation");
    requireCancelDisposition(
        &buffered_probe, kLineTaskCancelTeardown, "buffered detached queue teardown reported imprecise cancellation");
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 1 &&
                atomicLoadU32Relaxed(&buffered_line->allocation_refs) == 1,
            "detached queue teardown retained a scheduler line reference");
    // Loop destruction would also reclaim any timer missed by detached cleanup.
    require(wloopNTimers(loop) == env.timer_count_baseline &&
                masterpoolGetCheckedOut(GSTATE.masterpool_timers) == timer_records,
            "detached queue teardown retained a timer");
    requirePoolBaseline(&env, "teardown cancellation leaked a scheduling record");
    require(atomicLoadRelaxed(&buffered_probe.buffer_was_live_during_cancel),
            "detached queue teardown released the buffer before notification");
    require(atomicLoadRelaxed(&buffered_probe.buffer_releases) == 1,
            "detached queue teardown did not settle the buffer exactly once");
    sbuf_t *reacquired = reacquireTrackedPooledBuffer(buffered_line, buffered_buf);
    require(reacquired == buffered_buf, "detached queue teardown did not recycle the buffer to its owner pool");
    lineReuseBuffer(buffered_line, reacquired);

    /* Restore the now-empty resources so ordinary fixture teardown can own and
     * destroy them through the production path. */
    mutexLock(&worker->control_mutex);
    require(worker->loop == NULL && worker->message_queue == NULL,
            "worker resources were republished during detached teardown");
    worker->loop          = loop;
    worker->message_queue = queue;
    mutexUnlock(&worker->control_mutex);

    lineReleaseUnregistered(line);
    lineReleaseUnregistered(buffered_line);
    tunnelDestroy(buffered_tunnel);
    tunnelDestroy(probe_tunnel);
    tunnelchainDestroy(env.chain);
    env.chain = NULL;
    shutdownTestGlobalState();
}

static void testTimerInstallAdmissionBoundary(void)
{
    line_task_test_env_t env;
    lineTaskEnvSetup(&env);

    line_task_probe_t probe;
    probeReset(&probe);
    tunnel_t *probe_tunnel = probeTunnelCreate(&probe);
    line_t   *line         = createLine(&env, 0);

    workerMessagesTimerInstallTestRequestQuiesce();
    require(lineScheduleDelayedTask(line, probeTask, 60000, probe_tunnel, probeCancellation) ==
                kLineTaskSubmitTimerArmed,
            "a pending stop request interrupted owner-local timer installation");
    require(wloopQuiesceRequested(getWorkerLoop(0)) && ! wloopIsQuiescing(getWorkerLoop(0)),
            "timer install seam did not leave the owner turn active with a pending request");
    require(atomicLoadRelaxed(&probe.tasks) == 0 && atomicLoadRelaxed(&probe.cancellations) == 0,
            "armed final-turn timer settled before the owner entered quiescence");
    worker_t *worker = getWorker(0);
    require(workerInstallApplicationQuiesceRequest(worker, testShutdownContext()) != kWorkerQuiesceRequestUnavailable,
            "failed to install the timer-boundary worker quiesce context");
    workerPerformQuiesce(worker, testShutdownContext());
    requireCancelDisposition(
        &probe, kLineTaskCancelQuiesced, "final-turn timer did not settle during owner quiescence");
    // Owner quiescence also removes the fixture's DNS/system component timers.
    env.timer_count_baseline = 0;
    requirePoolBaseline(&env, "final-turn timer retained scheduler state after quiescence");

    probeReset(&probe);
    require(lineScheduleDelayedTask(line, probeTask, 25, probe_tunnel, probeCancellation) ==
                kLineTaskSubmitRejectedSettled,
            "effective quiescence did not refuse a new owner timer synchronously");
    requireCancelDisposition(&probe, kLineTaskCancelAdmissionClosed, "effective closure reported the wrong refusal");
    requirePoolBaseline(&env, "closed timer admission retained scheduler state");

    lineReleaseUnregistered(line);
    tunnelDestroy(probe_tunnel);
    lineTaskEnvTeardown(&env);
}

static void unexpectedPendingTimerCallback(wtimer_t *timer)
{
    discard timer;
    require(false, "raw loop destruction dispatched a pending timer callback");
}

static void testPendingTimerLoopDestruction(void)
{
    const long outstanding_before = eventloopAllocCount() - eventloopFreeCount();
    wloop_t   *loop               = wloopCreate(0, NULL, 0);
    wtimer_t  *pending_timer      = wtimerAdd(loop, unexpectedPendingTimerCallback, 60000, 1);
    wtimer_t  *heap_timer         = wtimerAdd(loop, unexpectedPendingTimerCallback, 60000, 1);

    require(pending_timer != NULL, "failed to install the raw-loop pending timer fixture");
    require(heap_timer != NULL, "failed to install the raw-loop heap timer fixture");
    wtimerTestMakePendingOneShot(pending_timer);
    require(wloopNTimers(loop) == 1, "pending one-shot fixture corrupted the remaining timer heap");

    wloopDestroy(&loop);
    require(loop == NULL, "raw loop destruction did not consume the loop");
    require(eventloopAllocCount() - eventloopFreeCount() == outstanding_before,
            "raw loop destruction leaked or mismatched the pending timer allocation");
}

int main(void)
{
    testCaseSet("line_task_scheduling_test");
    testPublishedTimeout();
    line_task_test_env_t env;
    lineTaskEnvSetup(&env);

    testSuccessfulSubmissions(&env);
    testDatagramTask(&env);
    testCachedResult(&env);
    testSynchronousRefusals(&env);
    testLineDeathNullAndBufferedSettlement(&env);
    testParticipantRetirement(&env, false);
    testParticipantRetirement(&env, true);
    testCancellationInTaskBatch(&env, kLineTaskCancelTunnelRetired);
    testCancellationInTaskBatch(&env, kLineTaskCancelLineAborting);
    testDeferredParticipant(&env, false);
    testDeferredParticipant(&env, true);
    testTransparentParticipant(&env, false);
    testTransparentParticipant(&env, true);
    testTaskDuringBacklog(&env);

    lineTaskEnvTeardown(&env);

    testQuiescenceSettlement();
    testTeardownSettlement(false);
    testTeardownSettlement(true);
    testTimerInstallAdmissionBoundary();
    testPendingTimerLoopDestruction();

    puts("line_task_scheduling_test: all cases passed");
    return 0;
}
