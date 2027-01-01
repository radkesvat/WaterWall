/*
 * Covers: shutdown manager.
 * Cases: process shutdown scenarios, admission while owners are publishing,
 * worker exit before join, startup publication and rollback, and finalization.
 * CTest: waterwall.shutdown_manager_unit
 * Organization: Subprocess scenarios and handoff races share the coordinator event trace and crash-safe
 * status oracle. They stay together so admission, degraded handoff and finalization are checked against
 * the same lifecycle.
 */
/*
 * Process shutdown manager: orderly off-main shutdown requests.
 *
 * Every successful case exits the process, so each scenario runs in a forked
 * child that reports back over an inherited pipe. The child builds a real global
 * state with several workers, arranges for a chosen worker to call
 * requestProgramShutdown(), and lets runMainThread() drive the normal shutdown.
 *
 * What is being pinned:
 *   - late exit observers run exactly once on the main thread, after workers
 *     and lwIP have stopped but before process-lifetime control state is freed;
 *   - a non-zero worker can request shutdown, return, and still be joined;
 *   - exit-code arbitration is deterministic (first non-zero wins);
 *   - duplicate requests coalesce instead of forcing an immediate _Exit();
 *   - a requester really unwinds before worker 0 needs its locks;
 *   - a request that cannot be handed off reports failure to its caller.
 */

#include "wloop_internal.h"
#include "worker_messages.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "wwapi.h"

#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>

enum
{
    kReportMagic     = 0x5744574DU, // "WDWM"
    kTestWorkerCount = 4,
    kWaitTimeoutMs   = 15000
};

/* One record per shutdown-callback invocation, so duplicates are visible. */
typedef struct
{
    uint32_t magic;
    uint64_t callback_tid;
    uint64_t main_tid;
    uint8_t  requesters_unwound;
    uint8_t  probe_mutex_acquired;
    uint8_t  handoff_reported_failure;
    uint8_t  workers_stopped;
    uint8_t  lwip_stopped;
    uint8_t  spontaneous_failure_admission_closed;
    uint8_t  spontaneous_failure_reason;
} shutdown_report_t;

typedef enum
{
    kScenarioWorkerSuccess = 0,
    kScenarioWorkerError,
    kScenarioTwoWorkers,
    kScenarioErrorThenSuccess,
    kScenarioSuccessThenError,
    kScenarioSuccessThenPreservedError,
    kScenarioProbeMutex,
    kScenarioWorkerZero,
    kScenarioDuplicateRequests,
    kScenarioSpontaneousWorkerFailure,
    kScenarioAdmittedTimers,
    kScenarioExitBarrier,
    kScenarioSingleWorker,
    kScenarioStopBeforeCommit,
    kScenarioPartialSpawn
} scenario_t;


// ---------------------------------------------------------------------------
// Child-side state
// ---------------------------------------------------------------------------

static int         child_report_fd = -1;
static scenario_t  child_scenario;
static atomic_int  requesters_ready;
static atomic_int  requesters_unwound;
static atomic_bool requesters_released;
static atomic_bool first_request_done;
static atomic_bool second_request_done;
static wmutex_t    probe_mutex;
static uint8_t     probe_mutex_acquired;
static uint8_t     unwind_target;
static wthread_t   poster_thread;
static bool        poster_thread_valid;
static unsigned    canceled_startup_messages;

typedef struct paused_timer_install_s
{
    atomic_bool entered;
    atomic_bool release;
    wtimer_t   *timer;
    wtimer_t   *after_request_timer;
} paused_timer_install_t;

/* Indexed by the checked owner WID. The requester only accesses the latches. */
static paused_timer_install_t               timer_installs[2];
static thread_local paused_timer_install_t *clock_pause;
static unsigned int                         wake_registrations;
static bool                                 fail_second_wake_registration;
static int                                  wake_fds[2];
static int                                  wake_poller_fds[2];
static unsigned int                         wake_closes[2];
static atomic_bool                          teardown_paused;
static atomic_bool                          exit_wait_started;

static bool waitForBool(atomic_bool *flag, unsigned int timeout_ms)
{
    for (unsigned int waited = 0; waited < timeout_ms; waited += 5)
    {
        if (atomicLoadExplicit(flag, memory_order_acquire))
        {
            return true;
        }
        wwSleepMS(5);
    }
    return atomicLoadExplicit(flag, memory_order_acquire);
}

static bool waitForCount(atomic_int *counter, uint8_t target, unsigned int timeout_ms)
{
    for (unsigned int waited = 0; waited < timeout_ms; waited += 5)
    {
        if (atomicLoadExplicit(counter, memory_order_acquire) >= (w_atomic_int_value_t) target)
        {
            return true;
        }
        wwSleepMS(5);
    }
    return atomicLoadExplicit(counter, memory_order_acquire) >= (w_atomic_int_value_t) target;
}

static void requireWorkerShortcutsCleared(wid_t wid)
{
    require(getWorkerLoop(wid) == NULL && getWorkerBufferPool(wid) == NULL && getWorkerWiosPool(wid) == NULL &&
                getWorkerContextPool(wid) == NULL,
            "worker retained shortcuts to destroyed resources");
}

/* Worker 2 has claimed teardown but still owns its saved loop. Hold it
 * there until the coordinator waits for Exited, even if worker 0 runs first. */
void __real_wloopDestroy(wloop_t **loop);
void __wrap_wloopDestroy(wloop_t **loop);

void __wrap_wloopDestroy(wloop_t **loop)
{
    if (child_scenario == kScenarioExitBarrier)
    {
        if (currentThreadOwnsWorker(2))
        {
            atomicStoreExplicit(&teardown_paused, true, memory_order_release);
            require(waitForBool(&exit_wait_started, kWaitTimeoutMs), "coordinator skipped the worker exit wait");
            require(getWorkerLoop(2) == *loop && getWorkerBufferPool(2) != NULL && getWorkerWiosPool(2) != NULL &&
                        getWorkerContextPool(2) != NULL,
                    "worker lost its shortcuts before loop destruction");
        }
        else if (currentThreadOwnsWorker(0))
        {
            require(waitForBool(&teardown_paused, kWaitTimeoutMs), "worker 2 did not reach loop destruction");
        }
    }
    __real_wloopDestroy(loop);
}

bool __real_workerWaitForPhase(worker_t *worker, worker_lifecycle_e phase, uint32_t timeout_ms);
bool __wrap_workerWaitForPhase(worker_t *worker, worker_lifecycle_e phase, uint32_t timeout_ms);

bool __wrap_workerWaitForPhase(worker_t *worker, worker_lifecycle_e phase, uint32_t timeout_ms)
{
    if (child_scenario == kScenarioExitBarrier && phase == kWorkerLifecycleExited && worker->wid == 2)
    {
        require(timeout_ms > 0 && ! __real_workerWaitForPhase(worker, phase, 0),
                "teardown was acknowledged before loop destruction");
        atomicStoreExplicit(&exit_wait_started, true, memory_order_release);
    }
    return __real_workerWaitForPhase(worker, phase, timeout_ms);
}

bool __real_workerJoin(worker_t *worker);
bool __wrap_workerJoin(worker_t *worker);

bool __wrap_workerJoin(worker_t *worker)
{
    if (child_scenario == kScenarioExitBarrier)
    {
        for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
            require(workerGetLifecycle(getWorker(wid)) >= kWorkerLifecycleExited,
                    "coordinator began joining before every worker acknowledged exit");
    }
    return __real_workerJoin(worker);
}

wthread_error_t __real_workerSpawn(worker_t *worker);
wthread_error_t __wrap_workerSpawn(worker_t *worker);

wthread_error_t __wrap_workerSpawn(worker_t *worker)
{
    if (child_scenario == kScenarioPartialSpawn && worker->wid == 2)
        return EAGAIN;
    return __real_workerSpawn(worker);
}

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);

unsigned long long __wrap_getHRTimeUs(void)
{
    paused_timer_install_t *install = clock_pause;
    if (install != NULL)
    {
        /* wtimerAddDeadline has accepted the operation and is stamping the
         * deadline before linking the timer into the owner's heap. */
        clock_pause = NULL;
        atomicStoreExplicit(&install->entered, true, memory_order_release);
        require(waitForBool(&install->release, kWaitTimeoutMs),
                "admitted timer publication was not released after the stop request");
    }
    return __real_getHRTimeUs();
}

int __real_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);

int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    if (fail_second_wake_registration && op == EPOLL_CTL_ADD)
    {
        require(wake_registrations < ARRAY_SIZE(wake_fds), "startup continued past the wake registration failure");
        require(getWorkerLoop((wid_t) wake_registrations)->eventfds[0] == fd,
                "the startup registration was not the expected worker wake read");
        wake_fds[wake_registrations]        = fd;
        wake_poller_fds[wake_registrations] = epfd;
        if (++wake_registrations == ARRAY_SIZE(wake_fds))
        {
            errno = ENOSPC;
            return -1;
        }
    }
    return __real_epoll_ctl(epfd, op, fd, event);
}

int __real_close(int fd);
int __wrap_close(int fd);

int __wrap_close(int fd)
{
    if (fail_second_wake_registration)
    {
        for (unsigned int i = 0; i < wake_registrations; ++i)
        {
            if (fd == wake_fds[i])
            {
                ++wake_closes[i];
            }
        }
    }
    return __real_close(fd);
}

static bool sameCleanup(ww_lifecycle_context_t actual, const ww_lifecycle_context_t *expected)
{
    return actual.scope == expected->scope && actual.close_policy == expected->close_policy;
}

static void requireSelectedCleanup(const ww_lifecycle_context_t *expected)
{
    ww_lifecycle_context_t context;
    require(applicationShutdownGetSelectedContext(&context) && sameCleanup(context, expected),
            "controller selected the wrong cleanup scope or close policy");
}

/* Late non-owning observer; all component and worker shutdown has completed. */
static void reportingExitCallback(void *userdata, int signum)
{
    discard userdata;
    discard signum;

    const bool rollback = child_scenario == kScenarioPartialSpawn || child_scenario == kScenarioStopBeforeCommit;
    require(applicationShutdownRuntimeCommitted() == ! rollback, "worker publication changed during shutdown");
    requireSelectedCleanup(rollback ? wwLifecycleStartupRollback() : wwLifecycleProcessShutdown());
    if (child_scenario == kScenarioStopBeforeCommit)
        require(canceled_startup_messages == 1, "rollback did not cancel the accepted startup message exactly once");

    if (child_scenario == kScenarioDuplicateRequests)
    {
        // A reentrant coordinator must neither repeat teardown nor steal finalization.
        applicationShutdownCoordinate();
        require(applicationShutdownGetPhase() == kApplicationShutdownDestroyingWorkers,
                "reentry during an exit observer changed the active shutdown sequence");
    }

    if (child_scenario == kScenarioProbeMutex)
    {
        // The worker join preceding this observer could not complete until the
        // requester returned and released the mutex.
        mutexLock(&probe_mutex);
        probe_mutex_acquired = 1;
        mutexUnlock(&probe_mutex);
    }

    if (child_scenario == kScenarioErrorThenSuccess || child_scenario == kScenarioSuccessThenError ||
        child_scenario == kScenarioSuccessThenPreservedError)
    {
        // Hold the sequence here until both requests have been issued, so the
        // arbitration result does not depend on how fast the process exits.
        discard waitForBool(&second_request_done, kWaitTimeoutMs);
    }

    /*
     * Wait (bounded) for every requester in this scenario to return from
     * requestProgramShutdown(). Sampling the counter immediately would only
     * record whichever requesters happened to be scheduled before worker 0
     * reached this callback, which is a race, not a property.
     *
     * The workers were joined before this observer, so the counter must already
     * be complete. The bounded wait keeps a useful diagnostic if a broken join
     * path reaches the observer anyway.
     */
    const bool all_unwound = waitForCount(&requesters_unwound, unwind_target, kWaitTimeoutMs);

    shutdown_report_t report        = {0};
    report.magic                    = kReportMagic;
    report.callback_tid             = (uint64_t) getTID();
    report.main_tid                 = GSTATE.main_thread_id;
    report.requesters_unwound       = (uint8_t) all_unwound;
    report.probe_mutex_acquired     = probe_mutex_acquired;
    report.handoff_reported_failure = 0;
    report.lwip_stopped             = (uint8_t) ! GSTATE.flag_lwip_initialized;
    report.workers_stopped          = 1;
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        const worker_t *worker = getWorker(wid);
        if (workerGetLifecycle(worker) != (wid == 0 ? kWorkerLifecycleExited : kWorkerLifecycleJoined) ||
            (wid != 0 && worker->thread_valid))
        {
            report.workers_stopped = 0;
            break;
        }
        requireWorkerShortcutsCleared(wid);
    }
    if (child_scenario == kScenarioSpontaneousWorkerFailure)
    {
        worker_t *failed_worker = getWorker(1);
        report.spontaneous_failure_admission_closed =
            (uint8_t) ! atomicLoadRelaxed(&failed_worker->message_admission_open);
        report.spontaneous_failure_reason =
            (uint8_t) (applicationShutdownGetReason() == kApplicationShutdownReasonWorkerFailure);
    }
    if (child_scenario == kScenarioAdmittedTimers)
    {
        require(timer_installs[0].timer == NULL && timer_installs[1].timer == NULL,
                "admitted timers were not reclaimed before worker teardown");
    }

    ssize_t written = write(child_report_fd, &report, sizeof(report));
    discard written;
}

static void noteUnwound(void)
{
    discard atomicIncExplicit(&requesters_unwound, memory_order_acq_rel);
}

static void synchronizeRequesters(void)
{
    discard atomicIncExplicit(&requesters_ready, memory_order_acq_rel);
    require(waitForCount(&requesters_ready, unwind_target, kWaitTimeoutMs),
            "not every shutdown requester entered its callback");
}

/*
 * Runs on the target worker's event loop.
 *
 * Both request callbacks are posted before either is allowed to proceed, then
 * released together. Without that gate the first worker's request could start
 * (and finish) the whole shutdown before the second worker's callback even ran,
 * which is not the concurrent case this scenario is meant to cover.
 */
static void firstRequestEventCB(wevent_t *ev)
{
    discard ev;

    require(applicationShutdownRuntimeCommitted(), "worker entered normal dispatch before runtime publication");
    discard waitForBool(&requesters_released, kWaitTimeoutMs);
    synchronizeRequesters();

    switch (child_scenario)
    {
    case kScenarioWorkerError:
        require(requestProgramShutdown(1), "worker request with a non-zero status was not accepted");
        break;

    case kScenarioProbeMutex:
        mutexLock(&probe_mutex);
        require(requestProgramShutdown(0), "worker request was not accepted while holding the probe mutex");
        // Keep the mutex a little longer than worker 0 needs to reach the
        // callback, so acquiring it there proves this thread was free to unwind.
        wwSleepMS(100);
        mutexUnlock(&probe_mutex);
        break;

    case kScenarioDuplicateRequests:
        require(requestProgramShutdown(0), "the first duplicate request was not accepted");
        require(requestProgramShutdown(0), "the coalesced duplicate request was rejected");
        require(requestProgramShutdown(0), "a third duplicate request was rejected");
        break;

    case kScenarioErrorThenSuccess:
        require(requestProgramShutdown(1), "the error request was not accepted");
        break;

    case kScenarioSuccessThenError:
    case kScenarioSuccessThenPreservedError:
        require(requestProgramShutdown(0), "the success request was not accepted");
        break;

    case kScenarioWorkerSuccess:
    case kScenarioTwoWorkers:
    case kScenarioWorkerZero:
    default:
        require(requestProgramShutdown(0), "worker request with a zero status was not accepted");
        break;
    }

    noteUnwound();
    atomicStoreExplicit(&first_request_done, true, memory_order_release);
}

/* Runs on a second worker; ordered after the first request where it matters. */
static void secondRequestEventCB(wevent_t *ev)
{
    discard ev;

    discard waitForBool(&requesters_released, kWaitTimeoutMs);
    synchronizeRequesters();

    switch (child_scenario)
    {
    case kScenarioErrorThenSuccess:
        discard waitForBool(&first_request_done, kWaitTimeoutMs);
        // A later zero must not overwrite the recorded error.
        require(requestProgramShutdown(0), "the trailing success request was rejected");
        break;

    case kScenarioSuccessThenError:
        discard waitForBool(&first_request_done, kWaitTimeoutMs);
        // A later non-zero must still win over the initial zero.
        require(requestProgramShutdown(1), "the trailing error request was rejected");
        break;

    case kScenarioSuccessThenPreservedError:
        discard waitForBool(&first_request_done, kWaitTimeoutMs);
        require(signalmanagerRequestShutdownPreservingAcceptedStatus(1),
                "the status-preserving trailing request was rejected");
        break;

    case kScenarioTwoWorkers:
    default:
        require(requestProgramShutdown(0), "the concurrent request was rejected");
        break;
    }

    noteUnwound();
    atomicStoreExplicit(&second_request_done, true, memory_order_release);
}

static void spontaneousWorkerFailureEventCB(wevent_t *ev)
{
    discard ev;
    noteUnwound();
}

static paused_timer_install_t *currentTimerInstall(void)
{
    const wid_t wid = getCurrentWorkerWID();
    require(wid < ARRAY_SIZE(timer_installs), "admitted timer installed on an unexpected worker");
    return &timer_installs[wid];
}

static void unexpectedTimerCB(wtimer_t *timer)
{
    discard timer;
    require(false, "an admitted timer callback ran after the worker observed stop");
}

static void reclaimAdmittedTimerCB(wevent_t *ev)
{
    wloop_t *loop = ev->loop;
    require(workerGetLifecycle(getCurrentWorker()) == kWorkerLifecycleQuiesceRequested &&
                ! wloopCurrentThreadInNormalCallback(loop),
            "timer cleanup did not run as control work before the quiescence acknowledgement");
    paused_timer_install_t *install = currentTimerInstall();
    require(wloopIsQuiescing(loop) && install->timer != NULL && install->after_request_timer != NULL,
            "final-turn timer handles were missing or reclaimed before effective quiescence");
    wtimerDeleteAndClear(&install->after_request_timer);
    wtimerDeleteAndClear(&install->timer);
}

static void installAdmittedTimerCB(wevent_t *ev)
{
    wloop_t                *loop        = ev->loop;
    paused_timer_install_t *install     = currentTimerInstall();
    const uint32_t          timer_count = wloopNTimers(loop);
    clock_pause                         = install;
    install->timer                      = wtimerAddDeadline(loop, unexpectedTimerCB, 1);
    require(clock_pause == NULL && install->timer != NULL && wloopNTimers(loop) == timer_count + 1U,
            "admitted timer did not publish its handle and count after closure");
    require(wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop),
            "the stop request changed admission before the owner's next checkpoint");
    install->after_request_timer = wtimerAddDeadline(loop, unexpectedTimerCB, 1);
    require(install->after_request_timer != NULL && wloopNTimers(loop) == timer_count + 2U,
            "the final admitted turn could not publish another timer after the request");

    wevent_t cleanup = {.cb = reclaimAdmittedTimerCB};
    require(wloopPostControlEvent(loop, &cleanup), "closed normal admission rejected owner timer cleanup");
}

static void requireWorkerStillPublishing(worker_t *worker)
{
    mutexLock(&worker->control_mutex);
    const bool stopped = wloopQuiesceRequested(worker->loop);
    mutexUnlock(&worker->control_mutex);
    require(workerGetLifecycle(worker) == kWorkerLifecycleQuiesceRequested && stopped,
            "worker did not remain at QuiesceRequested while its operation was paused");
    require(! workerRequestDrain(worker) && ! workerRequestTeardown(worker),
            "a paused owner allowed drain or teardown before quiescence");
}

static void requestShutdownDuringAdmittedTimers(void)
{
    require(waitForBool(&timer_installs[0].entered, kWaitTimeoutMs) &&
                waitForBool(&timer_installs[1].entered, kWaitTimeoutMs),
            "both owners did not reach timer publication");
    require(requestProgramShutdown(0), "shutdown was rejected while worker 0 was publishing a timer");
    require(applicationShutdownGetPhase() == kApplicationShutdownRequested,
            "the controller did not publish its request while worker 0 was paused");
    requireWorkerStillPublishing(getWorker(0));
    atomicStoreExplicit(&timer_installs[0].release, true, memory_order_release);

    /* Quiescing worker 0 follows the coordinator's request to every worker.
     * Worker 1 stays paused while the real coordinator waits for its ack. */
    require(workerWaitForPhase(getWorker(0), kWorkerLifecycleQuiesced, kWaitTimeoutMs),
            "the coordinator could not request worker 1 quiescence while its timer publication was paused");
    require(applicationShutdownGetPhase() == kApplicationShutdownQuiescingWorkers,
            "the coordinator advanced before worker 1 acknowledged quiescence");
    requireWorkerStillPublishing(getWorker(1));
    noteUnwound();
    atomicStoreExplicit(&timer_installs[1].release, true, memory_order_release);
}

typedef struct
{
    wid_t     wid;
    wevent_cb cb;
} post_request_t;

static post_request_t posts[2];
static uint8_t        posts_count;

static bool postRequestWhenWorkerLoopRuns(const post_request_t *post)
{
    worker_t *worker = getWorker(post->wid);

    for (unsigned int waited = 0; waited < kWaitTimeoutMs; waited += 5)
    {
        bool attempted = false;
        bool posted    = false;

        /*
         * Teardown detaches the loop under control_mutex. A foreign poster
         * holds that lifetime lock through wloopPostEvent().
         */
        mutexLock(&worker->control_mutex);
        wloop_t *loop = worker->loop;
        if (loop != NULL && wloopStatus(loop) == WLOOP_STATUS_RUNNING)
        {
            wevent_t ev;
            memoryZero(&ev, sizeof(ev));
            ev.loop = loop;
            ev.cb   = post->cb;
            weventSetPriority(&ev, WEVENT_HIGH_PRIORITY);

            attempted = true;
            posted    = wloopPostEvent(loop, &ev);
        }
        const bool loop_available = loop != NULL;
        mutexUnlock(&worker->control_mutex);

        if (attempted)
        {
            return posted;
        }
        if (! loop_available)
        {
            return false;
        }
        wwSleepMS(5);
    }

    return false;
}

/*
 * Helper thread: waits until the target loops are running, then posts the
 * callbacks using the wake channels prepared at runtime construction.
 */
static WTHREAD_ROUTINE(requestPosterMain) // NOLINT
{
    discard userdata;

    for (uint8_t i = 0; i < posts_count; ++i)
    {
        if (! postRequestWhenWorkerLoopRuns(&posts[i]))
        {
            const char *msg     = "FAIL: could not post the shutdown request onto the target worker\n";
            ssize_t     written = write(STDERR_FILENO, msg, strlen(msg));
            discard     written;
            _Exit(70);
        }
    }

    if (child_scenario == kScenarioAdmittedTimers)
    {
        requestShutdownDuringAdmittedTimers();
    }
    else
    {
        // Release queued requests together so the concurrent scenarios overlap.
        atomicStoreExplicit(&requesters_released, true, memory_order_release);
    }
    return 0;
}

static void joinPosterThread(void)
{
    if (poster_thread_valid)
    {
        require(safeThreadJoin(poster_thread), "failed to join the shutdown-request poster");
        poster_thread_valid = false;
    }
}

static void unexpectedStartupMessage(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard worker;
    discard arg1;
    discard arg2;
    discard arg3;
    require(false, "startup rollback dispatched a queued message");
}

static void cancelStartupMessage(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard arg1;
    discard arg2;
    discard arg3;
    require(reason == kWorkerMessageCancelQuiesced, "startup work survived until final queue teardown");
    ++canceled_startup_messages; // Read by the observer only after worker 1 joins.
}

static ww_construction_data_t childConstructionData(void)
{
    static char child_log_level[] = "FATAL";

    ww_construction_data_t init_data = {0};
    init_data.workers_count          = kTestWorkerCount;
    init_data.ram_profile            = kRamProfileS1Memory;
    init_data.mtu_size               = 1500;
    init_data.application_finalizer  = joinPosterThread;

    init_data.internal_logger_data.log_level = child_log_level;
    init_data.core_logger_data.log_level     = child_log_level;
    init_data.network_logger_data.log_level  = child_log_level;
    init_data.dns_logger_data.log_level      = child_log_level;
    return init_data;
}

_Noreturn static void runChild(scenario_t scenario, int report_fd)
{
    child_scenario  = scenario;
    child_report_fd = report_fd;
    mutexInit(&probe_mutex);

    ww_construction_data_t data = childConstructionData();
    if (scenario == kScenarioSingleWorker)
        data.workers_count = 1;
    const ww_startup_result_t startup = createGlobalState(data);
    require(! applicationShutdownRuntimeCommitted(), "construction released workers before startup completed");
    if (scenario == kScenarioPartialSpawn)
    {
        // Worker 1 must still run owner cleanup. The failed slot and all
        // later slots have no thread and finish during construction.
        require(! wwStartupSucceeded(startup) && getWorkersCount() == kTestWorkerCount && getWorker(1)->thread_valid,
                "expected a partial worker startup");
        for (wid_t wid = 2; wid < getWorkersCount(); ++wid)
        {
            const worker_t *worker = getWorker(wid);
            require(workerGetLifecycle(worker) == kWorkerLifecycleJoined && ! worker->thread_valid &&
                        worker->loop == NULL && worker->message_queue == NULL,
                    "unstarted worker retained resources after spawn failure");
            requireWorkerShortcutsCleared(wid);
        }
        registerAtExitCallBack(reportingExitCallback, NULL);
        require(signalmanagerArbitrateStartupFailure(startup.exit_code) != kApplicationShutdownRequestUnavailable,
                "partial startup could not request rollback");
        requireSelectedCleanup(wwLifecycleStartupRollback());
        require(! applicationShutdownCommitRuntime() && ! applicationShutdownRuntimeCommitted(),
                "partial startup released a spawned worker after rollback was requested");
        applicationShutdownCoordinate();
        _Exit(73);
    }
    require(wwStartupSucceeded(startup), "failed to create shutdown-manager fixture");

    // Exit observers are late and non-owning; the coordinator runs them after
    // worker/lwIP shutdown and before destroying process-lifetime state.
    registerAtExitCallBack(reportingExitCallback, NULL);

    switch (scenario)
    {
    case kScenarioStopBeforeCommit:
        // A queued startup message belongs to worker 1 even when startup never releases its loop.
        require(sendWorkerMessageForceQueueWithCleanup(
                    1, unexpectedStartupMessage, cancelStartupMessage, NULL, NULL, NULL) ==
                    kWorkerMessageSubmitAccepted,
                "worker refused the startup message");
        require(requestProgramShutdown(0), "failed to request shutdown before runtime commit");
        runMainThread();
        _Exit(74);

    case kScenarioTwoWorkers:
    case kScenarioErrorThenSuccess:
    case kScenarioSuccessThenError:
    case kScenarioSuccessThenPreservedError:
        unwind_target = 2;
        posts_count   = 2;
        posts[0].wid  = 1;
        posts[0].cb   = firstRequestEventCB;
        posts[1].wid  = 2;
        posts[1].cb   = secondRequestEventCB;
        break;

    case kScenarioSingleWorker:
    case kScenarioWorkerZero:
        unwind_target = 1;
        posts_count   = 1;
        posts[0].wid  = 0;
        posts[0].cb   = firstRequestEventCB;
        break;

    case kScenarioSpontaneousWorkerFailure:
        getWorkerLoop(1)->flags |= WLOOP_FLAG_RUN_ONCE;
        unwind_target = 1;
        posts_count   = 1;
        posts[0].wid  = 1;
        posts[0].cb   = spontaneousWorkerFailureEventCB;
        break;

    case kScenarioAdmittedTimers:
        unwind_target = 1;
        posts_count   = ARRAY_SIZE(timer_installs);
        for (wid_t wid = 0; wid < posts_count; ++wid)
        {
            posts[wid] = (post_request_t) {.wid = wid, .cb = installAdmittedTimerCB};
        }
        break;

    default:
        unwind_target = 1;
        posts_count   = 1;
        posts[0].wid  = 1;
        posts[0].cb   = firstRequestEventCB;
        break;
    }

    if (threadCreate(&poster_thread, requestPosterMain, NULL) != kWThreadErrorNone)
    {
        _Exit(71);
    }
    poster_thread_valid = true;

    runMainThread();
    _Exit(72); // runMainThread() must not return
}

// ---------------------------------------------------------------------------
// Parent-side driver
// ---------------------------------------------------------------------------

typedef struct
{
    unsigned int      record_count;
    shutdown_report_t first;
    int               exit_status;
    bool              exited_normally;
} scenario_result_t;

static scenario_result_t runScenario(scenario_t scenario)
{
    int report_pipe[2];
    require(pipe(report_pipe) == 0, "failed to create the shutdown report pipe");

    pid_t child = fork();
    require(child >= 0, "failed to fork the shutdown scenario child");

    if (child == 0)
    {
        discard close(report_pipe[0]);
        runChild(scenario, report_pipe[1]);
    }

    discard close(report_pipe[1]);

    scenario_result_t result = {0};
    shutdown_report_t record;

    for (;;)
    {
        ssize_t got = read(report_pipe[0], &record, sizeof(record));
        if (got == 0)
        {
            break;
        }
        if (got < 0)
        {
            break;
        }
        require(got == (ssize_t) sizeof(record), "received a truncated shutdown report record");
        require(record.magic == kReportMagic, "received a corrupted shutdown report record");
        if (result.record_count == 0)
        {
            result.first = record;
        }
        result.record_count++;
    }
    discard close(report_pipe[0]);

    int status = 0;
    require(waitpid(child, &status, 0) == child, "failed to wait for the shutdown scenario child");
    result.exited_normally = WIFEXITED(status);
    result.exit_status     = result.exited_normally ? WEXITSTATUS(status) : -1;
    return result;
}

static void checkCommonInvariants(const scenario_result_t *result, const char *label)
{
    char message[256];

    snprintf(message, sizeof(message), "%s: the child did not exit normally", label);
    require(result->exited_normally, message);

    snprintf(message,
             sizeof(message),
             "%s: shutdown callbacks ran %u times instead of exactly once",
             label,
             result->record_count);
    require(result->record_count == 1, message);

    snprintf(message, sizeof(message), "%s: the shutdown callback did not run on the main thread", label);
    require(result->first.callback_tid == result->first.main_tid, message);

    snprintf(message, sizeof(message), "%s: a shutdown requester did not unwind before cleanup ran", label);
    require(result->first.requesters_unwound == 1, message);

    snprintf(message, sizeof(message), "%s: an exit observer ran before every event worker stopped", label);
    require(result->first.workers_stopped == 1, message);

    snprintf(message, sizeof(message), "%s: an exit observer ran before lwIP stopped", label);
    require(result->first.lwip_stopped == 1, message);
}

static void expectExitStatus(const scenario_result_t *result, int expected, const char *label)
{
    char message[256];
    snprintf(message, sizeof(message), "%s: exit status was %d instead of %d", label, result->exit_status, expected);
    require(result->exit_status == expected, message);
}

static void testWorkerWakeRegistrationRollback(void)
{
    pid_t child = fork();
    require(child >= 0, "failed to fork wake registration rollback fixture");
    if (child == 0)
    {
        fail_second_wake_registration = true;
        require(createGlobalState(childConstructionData()).exit_code == 1,
                "the required worker wake registration failure did not fail startup");
        require(wake_registrations == ARRAY_SIZE(wake_fds), "startup did not exercise both worker wake registrations");
        for (size_t i = 0; i < ARRAY_SIZE(wake_fds); ++i)
        {
            require(wake_closes[i] == 1 && fcntl(wake_fds[i], F_GETFD) == -1 && errno == EBADF,
                    "rollback did not close the worker wake read descriptor exactly once");
            require(fcntl(wake_poller_fds[i], F_GETFD) == -1 && errno == EBADF,
                    "rollback left a worker poller descriptor open");
        }
        require(! GSTATE.flag_initialized && GSTATE.workers == NULL && GSTATE.shortcut_loops == NULL &&
                    ! currentThreadIsWorker(),
                "worker wake registration failure left runtime state published");
        _Exit(0);
    }

    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "worker wake registration rollback did not finish cleanly");
}

/* Runs a child with no worker-0 handoff available and returns its exit status. */
static int runHandoffFailureChild(bool request_error_first, int fallback_code)
{
    pid_t child = fork();
    require(child >= 0, "failed to fork the handoff failure child");

    if (child == 0)
    {
        GSTATE                = (ww_global_state_t) {0};
        GSTATE.main_thread_id = (uint64_t) getTID();

        // The controller and signal manager exist, but signalmanagerStart()
        // never created a control transport to worker 0.
        GSTATE.application_shutdown = applicationShutdownCreate();
        GSTATE.signal_manager       = signalmanagerCreate();

        if (requestProgramShutdown(request_error_first ? 1 : 0))
        {
            _Exit(80); // must not claim success without a handoff
        }
        // A failed request must not leave a phase behind that makes the next
        // request coalesce into a shutdown nobody will ever execute.
        if (requestProgramShutdown(0))
        {
            _Exit(81);
        }

        abortProgramNow(fallback_code);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child, "failed to wait for the handoff failure child");
    require(WIFEXITED(status), "the handoff failure child did not exit normally");
    return WEXITSTATUS(status);
}

/*
 * requestProgramShutdown() must report failure - not silently pretend success -
 * when no worker-0 handoff exists yet, and the documented fallback is a hard
 * abort carrying the arbitrated exit code.
 */
static void testHandoffFailure(void)
{
    // Nothing was recorded before the fallback, so the fallback code is used.
    require(runHandoffFailureChild(false, 3) == 3, "the handoff failure fallback used the wrong exit status");

    // Rejection occurs before publication, so an unavailable controller does
    // not retain status from a request it never accepted.
    require(runHandoffFailureChild(true, 0) == 0, "an unavailable request published an exit status");
}

typedef struct finalization_race_s
{
    atomic_bool start;
    int         exit_code;
    bool        finalized;
} finalization_race_t;

typedef struct request_race_s
{
    atomic_bool                          *start;
    application_shutdown_reason_e         reason;
    application_shutdown_request_result_e result;
} request_race_t;

typedef struct publication_race_s
{
    atomic_bool                           paused;
    atomic_bool                           release;
    atomic_bool                           second_entered;
    atomic_bool                           second_returned;
    application_shutdown_request_result_e first_result;
    application_shutdown_request_result_e second_result;
} publication_race_t;

typedef struct commit_request_race_s
{
    atomic_bool                           start;
    bool                                  commit_result;
    application_shutdown_request_result_e request_result;
} commit_request_race_t;

static void pauseBeforeRequestPublication(void *userdata)
{
    publication_race_t *race = userdata;
    atomicStoreExplicit(&race->paused, true, memory_order_release);
    while (! atomicLoadExplicit(&race->release, memory_order_acquire))
    {
        YIELD_THREAD();
    }
}

static void *firstPublicationRequester(void *userdata)
{
    publication_race_t *race = userdata;
    race->first_result       = applicationShutdownRequestTyped(0, kApplicationShutdownReasonProgrammatic);
    return NULL;
}

static void *secondPublicationRequester(void *userdata)
{
    publication_race_t *race = userdata;
    atomicStoreExplicit(&race->second_entered, true, memory_order_release);
    race->second_result = applicationShutdownRequestTyped(1, kApplicationShutdownReasonSubsystemFailure);
    atomicStoreExplicit(&race->second_returned, true, memory_order_release);
    return NULL;
}

static void *runtimeCommitRacer(void *userdata)
{
    commit_request_race_t *race = userdata;
    while (! atomicLoadExplicit(&race->start, memory_order_acquire))
    {
        YIELD_THREAD();
    }
    race->commit_result = applicationShutdownCommitRuntime();
    return NULL;
}

static void *firstRequestRacer(void *userdata)
{
    commit_request_race_t *race = userdata;
    while (! atomicLoadExplicit(&race->start, memory_order_acquire))
    {
        YIELD_THREAD();
    }
    race->request_result = applicationShutdownRequestTyped(0, kApplicationShutdownReasonProgrammatic);
    return NULL;
}

static void *requestRaceMain(void *userdata)
{
    request_race_t *race = userdata;
    while (! atomicLoadExplicit(race->start, memory_order_acquire))
    {
        YIELD_THREAD();
    }
    race->result = applicationShutdownRequestTyped(0, race->reason);
    return NULL;
}

static void *lateFailureMain(void *userdata)
{
    finalization_race_t *race = userdata;
    while (! atomicLoadExplicit(&race->start, memory_order_acquire))
    {
        YIELD_THREAD();
    }
    discard applicationShutdownRequestTyped(7, kApplicationShutdownReasonWorkerFailure);
    return NULL;
}

static void *finalizeMain(void *userdata)
{
    finalization_race_t *race = userdata;
    while (! atomicLoadExplicit(&race->start, memory_order_acquire))
    {
        YIELD_THREAD();
    }
    race->finalized = applicationShutdownBeginFinalizing(&race->exit_code);
    return NULL;
}

/* Fork before the race threads start. The child inherits an unlocked controller
 * whose status is still zero, so a phase violation must terminate it with 1. */
static void requirePhaseRejected(application_shutdown_phase_e phase)
{
    const pid_t child = fork();
    require(child >= 0, "could not fork the invalid phase case");
    if (child == 0)
    {
        applicationShutdownAdvancePhase(phase);
        _Exit(80);
    }

    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
            "the ordinary phase advance allowed an invalid shutdown transition");
}

static void claimShutdown(const ww_lifecycle_context_t *expected)
{
    ww_lifecycle_context_t context;
    requireSelectedCleanup(expected);
    require(workerGetLifecycle(getWorker(0)) == kWorkerLifecycleQuiesceRequested &&
                wloopQuiesceRequested(getWorker(0)->loop),
            "accepted shutdown did not install worker 0's durable stop");
    require(! applicationShutdownCommitRuntime(), "runtime committed after an accepted request");
    require(applicationShutdownRuntimeCommitted() == (expected->scope == kWwLifecycleProcessShutdown),
            "a rejected commit changed worker publication");
    require(applicationShutdownBeginCoordination(&context) && sameCleanup(context, expected) &&
                applicationShutdownGetPhase() == kApplicationShutdownClosingAdmissions,
            "claim did not start closing admissions with the selected cleanup");
    require(! applicationShutdownBeginCoordination(&context), "a second coordinator claimed cleanup");
}

static void advanceToWorkerDestruction(void)
{
    applicationShutdownAdvancePhase(kApplicationShutdownQuiescingWorkers);
    applicationShutdownAdvancePhase(kApplicationShutdownQuiescingExternalProducers);
    applicationShutdownAdvancePhase(kApplicationShutdownDrainingWorkers);
    applicationShutdownAdvancePhase(kApplicationShutdownStoppingComponents);
    applicationShutdownAdvancePhase(kApplicationShutdownDestroyingWorkers);
}

/* No loop thread runs in this handoff fixture. All racing callers have joined. */
static void resetHandoffFixture(worker_t *worker)
{
    applicationShutdownDestroy();
    atomicStoreRelaxed(&worker->lifecycle, kWorkerLifecycleInitialized);
    atomicStoreRelaxed(&worker->message_admission_open, true);
    atomicStoreRelaxed(&worker->loop->stop_requested, false);
    worker->loop->wakeup_pending = false;
    GSTATE.application_shutdown  = applicationShutdownCreate();
    require(GSTATE.application_shutdown != NULL && ! applicationShutdownRuntimeCommitted(),
            "could not recreate an uncommitted shutdown controller");
}

static void testDurableDegradedRequestAndFinalization(void)
{
    worker_t workers[2];
    wloop_t  loop;
    memoryZero(workers, sizeof(workers));
    memoryZero(&loop, sizeof(loop));

    workers[0].wid            = 0;
    workers[0].loop           = &loop;
    mutexInit(&workers[0].control_mutex);
    condmutexInit(&workers[0].control_condition_mutex);
    condvarInit(&workers[0].control_condition);
    atomic_init(&workers[0].lifecycle, kWorkerLifecycleInitialized);
    atomic_init(&workers[0].message_admission_open, true);

    mutexInit(&loop.custom_events_mutex);
    atomic_init(&loop.stop_requested, false);
    loop.eventfds[0] = -2;
    loop.eventfds[1] = -2;

    GSTATE                      = (ww_global_state_t) {0};
    GSTATE.flag_initialized     = true;
    GSTATE.main_thread_id       = (uint64_t) getTID();
    GSTATE.workers              = workers;
    GSTATE.workers_count        = ARRAY_SIZE(workers) - 1U;
    GSTATE.application_shutdown = applicationShutdownCreate();
    require(GSTATE.application_shutdown != NULL, "failed to create durable-request controller fixture");

    workers[0].loop = NULL;
    require(applicationShutdownRequestTyped(1, kApplicationShutdownReasonSubsystemFailure) ==
                kApplicationShutdownRequestUnavailable,
            "an unavailable worker-0 request was reported as accepted");
    require(applicationShutdownGetPhase() == kApplicationShutdownRunning &&
                applicationShutdownGetReason() == kApplicationShutdownReasonNone &&
                applicationShutdownGetExitCode() == 0,
            "an unavailable worker-0 request mutated the controller");
    ww_lifecycle_context_t selected_context;
    require(! applicationShutdownGetSelectedContext(&selected_context),
            "an unavailable worker-0 request selected a cleanup context");
    require(! globalstateRunShutdownSequence(), "cleanup started without an accepted request");
    requirePhaseRejected(kApplicationShutdownRequested);
    workers[0].loop = &loop;

    require(applicationShutdownRequestTyped(0, kApplicationShutdownReasonProgrammatic) ==
                kApplicationShutdownRequestAcceptedWakeDegraded,
            "a degraded wake did not report an accepted durable request");
    require(applicationShutdownGetPhase() == kApplicationShutdownRequested,
            "degraded wake rolled the controller back to Running");
    require(applicationShutdownRequestTyped(0, kApplicationShutdownReasonSignal) ==
                kApplicationShutdownRequestAlreadyAccepted,
            "a repeated request after degraded wake was not idempotent");
    require(applicationShutdownGetReason() == kApplicationShutdownReasonProgrammatic,
            "a repeated request replaced the first accepted reason");
    requirePhaseRejected(kApplicationShutdownClosingAdmissions);
    claimShutdown(wwLifecycleStartupRollback());
    int exit_code;
    require(! applicationShutdownBeginFinalizing(&exit_code), "result froze before worker destruction");
    requirePhaseRejected(kApplicationShutdownDrainingWorkers);
    advanceToWorkerDestruction();
    requirePhaseRejected(kApplicationShutdownStoppingComponents);
    requirePhaseRejected(kApplicationShutdownFinalizing);
    finalization_race_t race;
    memoryZero(&race, sizeof(race));
    atomic_init(&race.start, false);

    pthread_t failure_thread;
    pthread_t finalizer_thread;
    require(pthread_create(&failure_thread, NULL, lateFailureMain, &race) == 0,
            "failed to start late-failure race thread");
    require(pthread_create(&finalizer_thread, NULL, finalizeMain, &race) == 0,
            "failed to start finalization race thread");
    atomicStoreExplicit(&race.start, true, memory_order_release);
    require(pthread_join(failure_thread, NULL) == 0 && pthread_join(finalizer_thread, NULL) == 0,
            "failed to join finalization race threads");

    require(race.finalized, "the legal finalization transition was rejected");
    require(applicationShutdownGetReason() == kApplicationShutdownReasonProgrammatic,
            "finalization changed the primary request reason");
    requireSelectedCleanup(wwLifecycleStartupRollback());
    require(race.exit_code == 0 || race.exit_code == 7, "finalization captured an invalid exit status");
    require(applicationShutdownGetExitCode() == race.exit_code, "status changed after finalization froze it");

    resetHandoffFixture(&workers[0]);
    require(applicationShutdownAcceptSignal(SIGTERM) == kApplicationShutdownRequestAcceptedWakeDegraded,
            "a pre-commit signal request was not accepted");
    require(applicationShutdownGetReason() == kApplicationShutdownReasonSignal,
            "a pre-commit signal changed its diagnostic origin");
    requireSelectedCleanup(wwLifecycleStartupRollback());

    resetHandoffFixture(&workers[0]);
    require(applicationShutdownCommitRuntime() && applicationShutdownRuntimeCommitted(),
            "an uncontended runtime commit did not release workers");
    require(! applicationShutdownGetSelectedContext(&selected_context),
            "runtime commit alone selected a cleanup context");

    atomic_bool request_start;
    atomic_init(&request_start, false);
    request_race_t request_races[2] = {
        {.start = &request_start, .reason = kApplicationShutdownReasonProgrammatic},
        {.start = &request_start, .reason = kApplicationShutdownReasonSubsystemFailure},
    };
    pthread_t request_threads[2];
    require(pthread_create(&request_threads[0], NULL, requestRaceMain, &request_races[0]) == 0 &&
                pthread_create(&request_threads[1], NULL, requestRaceMain, &request_races[1]) == 0,
            "failed to start the first-request race threads");
    atomicStoreExplicit(&request_start, true, memory_order_release);
    require(pthread_join(request_threads[0], NULL) == 0 && pthread_join(request_threads[1], NULL) == 0,
            "failed to join the first-request race threads");

    int accepted_index = request_races[0].result == kApplicationShutdownRequestAcceptedWakeDegraded ? 0 : 1;
    int repeated_index = 1 - accepted_index;
    require(request_races[accepted_index].result == kApplicationShutdownRequestAcceptedWakeDegraded,
            "the first raced request did not retain degraded-wake acceptance");
    require(request_races[repeated_index].result == kApplicationShutdownRequestAlreadyAccepted,
            "the second raced request did not coalesce");
    require(applicationShutdownGetReason() == request_races[accepted_index].reason,
            "the raced controller did not preserve the first accepted reason");
    claimShutdown(wwLifecycleProcessShutdown());
    advanceToWorkerDestruction();
    require(applicationShutdownBeginFinalizing(&exit_code) && exit_code == 0 &&
                applicationShutdownGetReason() == request_races[accepted_index].reason,
            "finalization lost the selected shutdown result");
    requireSelectedCleanup(wwLifecycleProcessShutdown());
    applicationShutdownRecordSubsystemFailure();
    require(applicationShutdownGetExitCode() == 0 &&
                applicationShutdownGetReason() == request_races[accepted_index].reason &&
                ! applicationShutdownBeginFinalizing(&exit_code) &&
                applicationShutdownGetPhase() == kApplicationShutdownFinalizing,
            "a late failure or second finalization changed a frozen success");

    resetHandoffFixture(&workers[0]);

    publication_race_t publication_race;
    memoryZero(&publication_race, sizeof(publication_race));
    atomic_init(&publication_race.paused, false);
    atomic_init(&publication_race.release, false);
    atomic_init(&publication_race.second_entered, false);
    atomic_init(&publication_race.second_returned, false);
    applicationShutdownTestSetBeforePublicationHook(pauseBeforeRequestPublication, &publication_race);

    pthread_t first_publication_thread;
    pthread_t second_publication_thread;
    require(pthread_create(&first_publication_thread, NULL, firstPublicationRequester, &publication_race) == 0,
            "failed to start the first publication requester");
    require(waitForBool(&publication_race.paused, kWaitTimeoutMs),
            "the first publication requester did not reach the transaction seam");
    require(workerGetLifecycle(&workers[0]) == kWorkerLifecycleQuiesceRequested && wloopQuiesceRequested(&loop),
            "worker 0 and its loop had no durable stop before request publication");

    require(pthread_create(&second_publication_thread, NULL, secondPublicationRequester, &publication_race) == 0,
            "failed to start the second publication requester");
    require(waitForBool(&publication_race.second_entered, kWaitTimeoutMs),
            "the second publication requester did not enter");
    wwSleepMS(25);
    require(! atomicLoadExplicit(&publication_race.second_returned, memory_order_acquire),
            "a second requester observed acceptance before the first transaction published");

    atomicStoreExplicit(&publication_race.release, true, memory_order_release);
    require(pthread_join(first_publication_thread, NULL) == 0 && pthread_join(second_publication_thread, NULL) == 0,
            "failed to join the publication-race requesters");
    applicationShutdownTestSetBeforePublicationHook(NULL, NULL);
    require(publication_race.first_result == kApplicationShutdownRequestAcceptedWakeDegraded &&
                publication_race.second_result == kApplicationShutdownRequestAlreadyAccepted,
            "the serialized publication race returned invalid request results");

    resetHandoffFixture(&workers[0]);

    commit_request_race_t commit_race;
    memoryZero(&commit_race, sizeof(commit_race));
    atomic_init(&commit_race.start, false);

    pthread_t commit_thread;
    pthread_t request_thread;
    require(pthread_create(&commit_thread, NULL, runtimeCommitRacer, &commit_race) == 0 &&
                pthread_create(&request_thread, NULL, firstRequestRacer, &commit_race) == 0,
            "failed to start the commit/request race threads");
    atomicStoreExplicit(&commit_race.start, true, memory_order_release);
    require(pthread_join(commit_thread, NULL) == 0 && pthread_join(request_thread, NULL) == 0,
            "failed to join the commit/request race threads");
    require(commit_race.request_result == kApplicationShutdownRequestAcceptedWakeDegraded,
            "the commit/request race did not accept its first request");
    require(applicationShutdownRuntimeCommitted() == commit_race.commit_result,
            "commit/request race published a different result to workers");
    applicationShutdownRecordSubsystemFailure();
    require(applicationShutdownGetExitCode() == 1 &&
                applicationShutdownGetReason() == kApplicationShutdownReasonProgrammatic,
            "subsystem failure did not raise success while retaining the accepted origin");
    requireSelectedCleanup(commit_race.commit_result ? wwLifecycleProcessShutdown() : wwLifecycleStartupRollback());

    applicationShutdownDestroy();
    contvarDestroy(&workers[0].control_condition);
    condmutexDestroy(&workers[0].control_condition_mutex);
    mutexDestroy(&workers[0].control_mutex);
    mutexDestroy(&loop.custom_events_mutex);
    GSTATE = (ww_global_state_t) {0};
}

int main(void)
{
    testCaseSet("shutdown_manager_test");
    scenario_result_t result;

    // 1. A non-zero worker completes successfully.
    result = runScenario(kScenarioWorkerSuccess);
    checkCommonInvariants(&result, "worker success");
    expectExitStatus(&result, 0, "worker success");

    result = runScenario(kScenarioExitBarrier);
    checkCommonInvariants(&result, "worker exit before join");
    expectExitStatus(&result, 0, "worker exit before join");

    result = runScenario(kScenarioSingleWorker);
    checkCommonInvariants(&result, "single worker");
    expectExitStatus(&result, 0, "single worker");

    result = runScenario(kScenarioPartialSpawn);
    checkCommonInvariants(&result, "partial worker startup");
    expectExitStatus(&result, 1, "partial worker startup");

    result = runScenario(kScenarioStopBeforeCommit);
    checkCommonInvariants(&result, "pre-commit worker cancellation");
    expectExitStatus(&result, 0, "pre-commit worker cancellation");

    // 2. A non-zero worker reports an error; cleanup still runs.
    result = runScenario(kScenarioWorkerError);
    checkCommonInvariants(&result, "worker error");
    expectExitStatus(&result, 1, "worker error");

    // 3. Two workers request shutdown; cleanup runs once and both unwind.
    result = runScenario(kScenarioTwoWorkers);
    checkCommonInvariants(&result, "two workers");
    require(result.first.requesters_unwound == 1, "not every concurrent requester unwound");
    expectExitStatus(&result, 0, "two workers");

    // 4. An error is recorded first; a later success must not overwrite it.
    result = runScenario(kScenarioErrorThenSuccess);
    checkCommonInvariants(&result, "error then success");
    expectExitStatus(&result, 1, "error then success");

    // 5. A success is recorded first; the error must still win.
    result = runScenario(kScenarioSuccessThenError);
    checkCommonInvariants(&result, "success then error");
    expectExitStatus(&result, 1, "success then error");

    // 6. A terminal reconciliation refusal caused by an accepted shutdown must
    //    not race that success and upgrade its status.
    result = runScenario(kScenarioSuccessThenPreservedError);
    checkCommonInvariants(&result, "success then status-preserving error");
    expectExitStatus(&result, 0, "success then status-preserving error");

    // 7. The requester holds a lock across the request and releases it after
    //    returning; a shutdown callback on worker 0 must be able to take it.
    result = runScenario(kScenarioProbeMutex);
    checkCommonInvariants(&result, "probe mutex");
    require(result.first.probe_mutex_acquired == 1, "the shutdown callback could not acquire the requester's mutex");
    expectExitStatus(&result, 0, "probe mutex");

    // 8. A worker-0 request follows the same once-only state machine and does
    //    not recursively execute callbacks.
    result = runScenario(kScenarioWorkerZero);
    checkCommonInvariants(&result, "worker zero");
    expectExitStatus(&result, 0, "worker zero");

    // 9. Duplicate programmatic requests coalesce instead of forcing an exit.
    result = runScenario(kScenarioDuplicateRequests);
    checkCommonInvariants(&result, "duplicate requests");
    expectExitStatus(&result, 0, "duplicate requests");

    result = runScenario(kScenarioSpontaneousWorkerFailure);
    checkCommonInvariants(&result, "spontaneous worker failure");
    require(result.first.spontaneous_failure_admission_closed, "spontaneous worker failure retained message admission");
    require(result.first.spontaneous_failure_reason, "spontaneous worker failure did not select WorkerFailure origin");
    expectExitStatus(&result, 1, "spontaneous worker failure");

    result = runScenario(kScenarioAdmittedTimers);
    checkCommonInvariants(&result, "admitted timer publication while stopping");
    expectExitStatus(&result, 0, "admitted timer publication while stopping");

    testWorkerWakeRegistrationRollback();

    // Handoff failure before worker 0 is available.
    testHandoffFailure();

    testDurableDegradedRequestAndFinalization();

    return 0;
}
