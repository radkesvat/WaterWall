/*
 * Covers: due/overdue timer polling, socket/custom-event/worker-message progress,
 * timer priority, wait rounding, backend errors, quiescence and deferred ownership.
 * Setup: Real Linux epoll/eventfd, socketpairs and a registered worker with its
 * real message queue. Controlled clocks make timer overruns deterministic;
 * link wrappers observe epoll/sleep arguments without inferring waits from timing.
 * Limits: No throughput claim or runtime coverage of other poller backends.
 * CTest: waterwall.wloop_timer_fairness_unit
 */
#include "wevent.h"

#include "fixtures/worker_registry_fixture.h"
#include "test_assert.h"
#include "wloop_internal.h"
#include "worker_messages.h"

#include <sys/epoll.h>
#include <sys/wait.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static thread_local uint64_t clock_us;
static thread_local time_t   clock_seconds;
static thread_local bool     clock_frozen;
static unsigned int          poll_calls;
static int                   poll_timeout;
static unsigned int          sleep_calls;
static useconds_t            sleep_us;
static bool                  fail_poll;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
time_t             __real_time(time_t *value);
time_t             __wrap_time(time_t *value);
int                __real_gettimeofday(struct timeval *value, void *timezone);
int                __wrap_gettimeofday(struct timeval *value, void *timezone);
int                __real_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);
int                __wrap_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);
int                __real_usleep(useconds_t usec);
int                __wrap_usleep(useconds_t usec);

unsigned long long __wrap_getHRTimeUs(void)
{
    return clock_frozen ? clock_us : __real_getHRTimeUs();
}

time_t __wrap_time(time_t *value)
{
    if (! clock_frozen)
    {
        return __real_time(value);
    }
    if (value != NULL)
    {
        *value = clock_seconds;
    }
    return clock_seconds;
}

int __wrap_gettimeofday(struct timeval *value, void *timezone)
{
    if (! clock_frozen)
    {
        return __real_gettimeofday(value, timezone);
    }
    value->tv_sec  = clock_seconds;
    value->tv_usec = 0;
    return 0;
}

int __wrap_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
    ++poll_calls;
    poll_timeout = timeout;
    if (fail_poll)
    {
        fail_poll = false;
        errno     = EIO;
        return -1;
    }
    return __real_epoll_wait(epfd, events, maxevents, timeout);
}

int __wrap_usleep(useconds_t usec)
{
    ++sleep_calls;
    sleep_us = usec;
    return clock_frozen ? 0 : __real_usleep(usec);
}

typedef struct fixture_s
{
    test_worker_registry_t     registry;
    master_pool_t             *masters[4];
    threadsafe_generic_pool_t *wio_pools[1];
    buffer_pool_t             *buffers;
    worker_t                  *worker;
    wloop_t                   *loop;
} fixture_t;

static void fixtureInit(fixture_t *fix, bool with_io)
{
    memoryZero(fix, sizeof(*fix));
    clock_us      = __real_getHRTimeUs();
    clock_seconds = __real_time(NULL);
    clock_frozen  = true;
    poll_calls = sleep_calls = 0;
    poll_timeout             = -1;
    sleep_us                 = 0;
    GSTATE.workers_count     = 1;
    testWorkerRegistryInstall(&fix->registry);
    testWorkerBindWID(0);

    for (size_t i = 0; i < ARRAY_SIZE(fix->masters); ++i)
    {
        fix->masters[i] = masterpoolCreateWithCapacity(64);
    }
    fix->buffers = bufferpoolCreate(
        fix->masters[0], fix->masters[1], fix->masters[2], 64, 8192, MEDIUM_BUFFER_SIZE_RAM_HIGH, 1024, 8192, 8192);
    fix->wio_pools[0] = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(fix->masters[3], sizeof(wio_t), 64);
    GSTATE.shortcut_wios_pools = fix->wio_pools;
    fix->loop                  = wloopCreateWorker(0, with_io ? fix->buffers : NULL, 0);
    require(! with_io || wloopPrepareWakeup(fix->loop), "failed to prepare the fairness wake channel");
    /* Exact calendar deadlines must not race a real wall-clock second boundary. */
    fix->loop->start_ms = (uint64_t) clock_seconds * 1000U;
    wloopUpdateTime(fix->loop);
    atomicStoreExplicit(&fix->loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    fix->worker              = getWorker(0);
    fix->worker->loop        = fix->loop;
    fix->worker->buffer_pool = fix->buffers;
    mutexInit(&fix->worker->control_mutex);
    workerMessagesInit(fix->worker);
    require(workerMessagesOpenAdmission(fix->worker), "failed to open worker-message admission");
    require(strcmp(wioGetEngine(), "epoll") == 0, "fixture must exercise native epoll");
}

static void fixtureCleanup(fixture_t *fix)
{
    workerMessagesCloseAdmission(fix->worker);
    const bool woken = wloopCloseNormalAdmission(fix->loop);
    require(wloopQuiesceRequested(fix->loop) && woken == (fix->loop->bufpool != NULL),
            "loop admission closure did not match wake channel availability");
    wloopBeginQuiesce(fix->loop);
    workerMessagesCleanupPending(fix->worker);
    wloopQuiesceNormalWork(fix->loop);
    workerMessagesDestroy(fix->worker);
    wloopDestroy(&fix->loop);
    mutexDestroy(&fix->worker->control_mutex);
    bufferpoolDestroy(fix->buffers);
    threadsafegenericpoolDestroy(fix->wio_pools[0]);
    for (size_t i = 0; i < ARRAY_SIZE(fix->masters); ++i)
    {
        require(masterpoolGetCheckedOut(fix->masters[i]) == 0, "fixture leaked pooled storage");
        masterpoolMakeEmpty(fix->masters[i]);
        masterpoolDestroy(fix->masters[i]);
    }
    GSTATE.shortcut_wios_pools = NULL;
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&fix->registry);
    GSTATE.workers_count = 0;
    clock_frozen         = false;
}

typedef struct progress_s
{
    unsigned int expected_timers;
    unsigned int timers;
    unsigned int sockets;
    unsigned int custom_events;
    unsigned int messages;
    unsigned int cleanups;
    bool         overrun;
    bool         quiesce;
} progress_t;

static void timerCallback(wtimer_t *timer)
{
    progress_t *progress = weventGetUserdata(timer);
    ++progress->timers;
    if (progress->overrun)
    {
        /* A finite 2 ms callback outlasts the repeating timer's 1 ms interval. */
        clock_us += 2000;
    }
    if (progress->quiesce)
    {
        require(wloopRequestQuiesce(timer->loop), "timer could not request quiescence");
    }
}

static void socketCallback(wio_t *io, sbuf_t *buf)
{
    progress_t *progress = weventGetUserdata(io);
    require(progress->timers == progress->expected_timers, "socket ran before due timer");
    require(sbufGetLength(buf) == 1 && *(const char *) sbufGetRawPtr(buf) == 'x', "socket payload changed");
    ++progress->sockets;
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
}

static int registerSocket(fixture_t *fix, progress_t *progress)
{
    int pair[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair failed");
    wio_t *io = wRead(fix->loop, pair[0], socketCallback);
    require(io != NULL, "socket registration failed");
    weventSetUserData(io, progress);
    return pair[1];
}

static void customCallback(wevent_t *event)
{
    progress_t *progress = weventGetUserdata(event);
    require(progress->timers == progress->expected_timers, "custom event ran before due timer");
    ++progress->custom_events;
}

static void messageCallback(void *owner, void *arg1, void *arg2, void *arg3)
{
    worker_t   *worker   = owner;
    progress_t *progress = arg1;
    discard     arg3;
    require(currentThreadOwnsWorker(worker->wid), "message ran off its owner worker");
    require(progress->timers == progress->expected_timers, "message ran before due timer");
    require(*(unsigned int *) arg2 == progress->expected_timers, "message lost its owned payload");
    ++progress->messages;
    memoryFree(arg2);
}

static void messageCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    progress_t *progress = arg1;
    discard     arg3;
    require(reason == kWorkerMessageCancelQuiesced, "unexpected message cancellation");
    ++progress->cleanups;
    memoryFree(arg2);
}

static WTHREAD_ROUTINE(postMessage)
{
    progress_t   *progress = userdata;
    unsigned int *payload  = memoryAllocate(sizeof(*payload));
    *payload               = progress->expected_timers;
    require(! currentThreadIsWorker(), "poster unexpectedly owns worker state");
    require(sendWorkerMessageForceQueueWithCleanup(0, messageCallback, messageCleanup, progress, payload, NULL) ==
                kWorkerMessageSubmitAccepted,
            "worker message was not accepted");
    return 0;
}

static void queueReadyWork(fixture_t *fix, progress_t *progress, int peer)
{
    require(send(peer, "x", 1, 0) == 1, "failed to make socket readable");
    wevent_t event = {.cb = customCallback, .userdata = progress};
    require(wloopPostEvent(fix->loop, &event), "custom event was not accepted");
    require(fix->loop->eventfds[0] >= 0 && fix->loop->eventfds[0] == fix->loop->eventfds[1],
            "fixture must exercise the native eventfd wake path");
    wthread_t thread;
    require(threadCreate(&thread, postMessage, progress) == kWThreadErrorNone, "message poster did not start");
    require(threadJoin(thread) == 0, "message poster did not join");
}

static void setDeadline(wloop_t *loop, wtimer_t *timer, int64_t offset_us)
{
    wloopUpdateTime(loop);
    const bool     realtime = timer->event_type == WEVENT_TYPE_PERIOD;
    struct heap   *heap     = realtime ? &loop->realtimers : &loop->timers;
    const uint64_t now      = realtime ? wloopNowUS(loop) : loop->cur_hrtime;
    heap_remove(heap, &timer->node);
    timer->next_timeout = (uint64_t) ((int64_t) now + offset_us);
    heap_insert(heap, &timer->node);
}

static void testOverdueProgress(bool quiesce)
{
    fixture_t fix;
    fixtureInit(&fix, true);
    progress_t progress = {.overrun = true, .quiesce = quiesce};
    int        peer     = registerSocket(&fix, &progress);
    wtimer_t  *timer    = wtimerAdd(fix.loop, timerCallback, 1, INFINITE);
    require(timer != NULL, "repeating timer was not installed");
    weventSetUserData(timer, &progress);
    setDeadline(fix.loop, timer, -1000);

    const unsigned int rounds = quiesce ? 1 : 4;
    for (unsigned int round = 1; round <= rounds; ++round)
    {
        progress.expected_timers = round;
        queueReadyWork(&fix, &progress, peer);
        require(timer->next_timeout < clock_us, "timer overrun did not persist into the next round");
        require(wloopProcessEvents(fix.loop, 100) >= 0, "event processing failed");
        require(progress.timers == round, "overdue timer did not progress");
        require(progress.sockets == round, "overdue timer starved ready socket work");
        require(progress.custom_events == round, "overdue timer starved custom events");
        require(progress.messages == round, "overdue timer starved accepted worker messages");
        require(poll_calls == round && poll_timeout == 0, "overdue timer must poll with timeout zero");
        require(sleep_calls == 0, "loop slept despite registered I/O");
        require(timer->active && timer->repeat == INFINITE, "progress depended on stopping the timer");
    }
    if (quiesce)
    {
        require(! wloopIsQuiescing(fix.loop), "a timer request interrupted its admitted turn");
        require(wloopProcessEvents(fix.loop, 0) == 0 && wloopIsQuiescing(fix.loop) && progress.timers == 1 &&
                    progress.sockets == 1 && progress.custom_events == 1 && progress.messages == 1,
                "the next zero-timeout checkpoint did not stop the overdue timer and ready work");
    }
    closesocket(peer);
    fixtureCleanup(&fix);
    require(progress.cleanups == 0, "an executed worker message was also canceled");
}

static void testWaitSelection(bool realtime, bool with_io, int64_t offset_us, int expected_ms)
{
    fixture_t fix;
    fixtureInit(&fix, with_io);
    progress_t progress = {.expected_timers = offset_us <= 0 ? 1U : 0U};
    int        peer     = with_io ? registerSocket(&fix, &progress) : -1;
    wtimer_t  *timer    = realtime ? wtimerAddPeriod(fix.loop, timerCallback, -1, -1, -1, -1, -1, INFINITE)
                                   : wtimerAdd(fix.loop, timerCallback, 1, INFINITE);
    require(timer != NULL, "wait-selection timer was not installed");
    weventSetUserData(timer, &progress);
    setDeadline(fix.loop, timer, offset_us);
    if (with_io)
    {
        require(send(peer, "x", 1, 0) == 1, "wait-selection socket was not made readable");
    }
    require(wloopProcessEvents(fix.loop, 100) >= 0, "wait-selection processing failed");
    require(progress.timers == progress.expected_timers, "timer expiration changed");
    if (with_io)
    {
        require(poll_calls == 1 && poll_timeout == expected_ms, "incorrect backend timeout");
        require(progress.sockets == 1 && sleep_calls == 0, "ready socket did not progress through polling");
        closesocket(peer);
    }
    else
    {
        require(poll_calls == 0, "empty loop attempted to poll");
        require(sleep_calls <= 1 && sleep_us == (useconds_t) expected_ms * 1000U, "incorrect no-I/O sleep");
        require(expected_ms == 0 || sleep_calls == 1, "future timer skipped its wait");
    }
    fixtureCleanup(&fix);
}

static void testOverdueBackendError(void)
{
    fixture_t fix;
    fixtureInit(&fix, true);
    progress_t progress = {0};
    int        peer     = registerSocket(&fix, &progress);
    wtimer_t  *timer    = wtimerAdd(fix.loop, timerCallback, 1, INFINITE);
    require(timer != NULL, "backend-error timer was not installed");
    weventSetUserData(timer, &progress);
    setDeadline(fix.loop, timer, -1000);
    fail_poll = true;
    require(wloopProcessEvents(fix.loop, 100) == kWLoopRunErrorBackend, "overdue timer hid backend failure");
    require(poll_calls == 1 && poll_timeout == 0, "backend failure did not follow a nonblocking poll");
    require(progress.timers == 0 && progress.sockets == 0, "callbacks ran after backend failure");
    closesocket(peer);
    fixtureCleanup(&fix);
}

typedef struct deferred_probe_s
{
    wloop_t          *loop;
    wloop_deferred_t  first;
    wloop_deferred_t  canceled;
    wloop_deferred_t  last;
    wloop_deferred_t *freed;
    unsigned          order[8];
    unsigned          count;
} deferred_probe_t;

static void deferredLast(void *userdata)
{
    deferred_probe_t *probe      = userdata;
    probe->order[probe->count++] = 3;
}

static void deferredCanceled(void *userdata)
{
    deferred_probe_t *probe      = userdata;
    probe->order[probe->count++] = 2;
}

static void deferredFirst(void *userdata)
{
    deferred_probe_t *probe = userdata;
    require(! wloopDeferPending(&probe->first), "record not idle at callback");
    probe->order[probe->count++] = 1;
    require(wloopProcessEvents(probe->loop, 0) == kWLoopRunErrorAlreadyRunning, "recursive step accepted");
    require(wloopRun(probe->loop) == kWLoopRunErrorAlreadyRunning, "recursive run accepted");
    require(wloopDeferCancel(probe->loop, &probe->canceled), "could not cancel captured record");
    require(wloopDefer(probe->loop, &probe->canceled, deferredCanceled, probe), "could not reuse canceled record");
    require(wloopDefer(probe->loop, &probe->first, deferredLast, probe), "could not requeue running record");
}

static void deferredFree(void *userdata)
{
    deferred_probe_t *probe = userdata;
    require(! wloopDeferPending(probe->freed), "freed record still linked");
    memoryFree(probe->freed);
    probe->freed                 = NULL;
    probe->order[probe->count++] = 4;
}

typedef struct deferred_foreign_call_s
{
    deferred_probe_t *probe;
    bool              cancel;
} deferred_foreign_call_t;

static WTHREAD_ROUTINE(deferredForeign)
{
    const deferred_foreign_call_t *call  = userdata;
    deferred_probe_t              *probe = call->probe;
    if (call->cancel)
        discard wloopDeferCancel(probe->loop, &probe->first);
    else
        discard wloopDefer(probe->loop, &probe->last, deferredLast, probe);
    return 0;
}

static void testDeferredForeignAbort(void)
{
    fixture_t fix;
    fixtureInit(&fix, false);
    deferred_probe_t probe = {.loop = fix.loop};
    require(wloopDefer(fix.loop, &probe.first, deferredFirst, &probe), "owner submit refused");

    for (unsigned int cancel = 0; cancel < 2; ++cancel)
    {
        pid_t child = fork();
        require(child >= 0, "failed to fork deferred ownership test");
        if (child == 0)
        {
            deferred_foreign_call_t call = {.probe = &probe, .cancel = cancel != 0};
            wthread_t               thread;
            if (threadCreate(&thread, deferredForeign, &call) != kWThreadErrorNone)
                _Exit(2);
            discard threadJoin(thread);
            _Exit(0);
        }

        int status = 0;
        require(waitpid(child, &status, 0) == child, "failed to wait for deferred ownership test");
        require(WIFEXITED(status) && WEXITSTATUS(status) == 1,
                cancel ? "foreign cancellation of a pending record did not hard-abort"
                       : "foreign submission of an idle record did not hard-abort");
    }

    require(wloopDeferCancel(fix.loop, &probe.first), "owner cancel refused");
    fixtureCleanup(&fix);
}

static void testDeferredDetachedWorkerAbort(void)
{
    fixture_t fix;
    fixtureInit(&fix, false);

    pid_t child = fork();
    require(child >= 0, "failed to fork detached worker test");
    if (child == 0)
    {
        // Create the target in the child so its TID is also the creator TID.
        fix.worker->loop = wloopCreateWorker(0, NULL, 0);
        wloop_t                *loop;
        worker_message_queue_t *queue;
        workerMessagesCloseAdmissionAndDetach(fix.worker, &loop, &queue);
        testWorkerUnbindWID();

        // The creator is now unbound, but the live loop still belongs to the worker.
        deferred_probe_t probe = {.loop = loop};
        discard          wloopDefer(loop, &probe.last, deferredLast, &probe);
        _Exit(0);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child, "failed to wait for detached worker test");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 1, "detached worker loop admitted its creator as owner");
    fixtureCleanup(&fix);
}

static void testDeferredSnapshot(void)
{
    fixture_t fix;
    fixtureInit(&fix, false);
    deferred_probe_t probe = {.loop = fix.loop};
    probe.freed            = memoryAllocateZero(sizeof(*probe.freed));
    const uint32_t active  = wloopNActives(fix.loop);
    require(wloopDefer(fix.loop, &probe.first, deferredFirst, &probe), "first submit refused");
    require(! wloopDefer(fix.loop, &probe.first, deferredLast, &probe), "duplicate accepted");
    require(wloopDefer(fix.loop, &probe.canceled, deferredCanceled, &probe), "second submit refused");
    require(wloopDefer(fix.loop, &probe.last, deferredLast, &probe), "third submit refused");
    require(wloopDefer(fix.loop, probe.freed, deferredFree, &probe), "free submit refused");
    require(probe.count == 0 && wloopNActives(fix.loop) == active + 4, "inline dispatch or wrong accounting");
    require(wloopProcessEvents(fix.loop, 100) == 3, "snapshot dispatch count");
    require(probe.count == 3 && probe.order[0] == 1 && probe.order[1] == 3 && probe.order[2] == 4,
            "snapshot FIFO/cancellation incorrect");
    require(wloopProcessEvents(fix.loop, 100) == 2, "next snapshot dispatch count");
    require(probe.count == 5 && probe.order[3] == 2 && probe.order[4] == 3, "requeue FIFO incorrect");
    require(sleep_calls == 0 && wloopNActives(fix.loop) == active, "deferred work slept or leaked active events");
    fixtureCleanup(&fix);
}

typedef struct deferred_progress_s
{
    wloop_t         *loop;
    wloop_deferred_t item;
    unsigned         calls;
} deferred_progress_t;

static void deferredRepeat(void *userdata)
{
    deferred_progress_t *progress = userdata;
    ++progress->calls;
    require(wloopDefer(progress->loop, &progress->item, deferredRepeat, progress), "repeat refused");
}

static void deferredStop(void *userdata)
{
    deferred_progress_t *progress = userdata;
    ++progress->calls;
    require(wloopRequestQuiesce(progress->loop), "quiesce wake refused");
    require(! wloopIsQuiescing(progress->loop), "a deferred request interrupted its admitted turn");
}

static void testDeferredProgress(void)
{
    fixture_t fix;
    fixtureInit(&fix, true);
    deferred_progress_t progress = {.loop = fix.loop};
    progress_t          other    = {0};
    int                 peer     = registerSocket(&fix, &other);
    wtimer_t           *timer    = wtimerAdd(fix.loop, timerCallback, 1, INFINITE);
    require(timer != NULL, "timer refused");
    weventSetUserData(timer, &other);
    require(wloopDefer(fix.loop, &progress.item, deferredRepeat, &progress), "repeat initial submit refused");
    for (unsigned i = 1; i <= 3; ++i)
    {
        other.expected_timers = i;
        setDeadline(fix.loop, timer, 0);
        queueReadyWork(&fix, &other, peer);
        require(wloopProcessEvents(fix.loop, 100) >= 0, "deferred turn failed");
        require(progress.calls == i && other.timers == i && other.sockets == i && other.custom_events == i &&
                    other.messages == i && poll_timeout == 0,
                "deferred repeat starved ready work or extended snapshot");
    }
    require(wloopDeferCancel(fix.loop, &progress.item), "repeat cancel failed");
    wloop_deferred_t stop = {0};
    require(wloopDefer(fix.loop, &stop, deferredStop, &progress), "stop submit refused");
    require(wloopDefer(fix.loop, &progress.item, deferredRepeat, &progress), "suffix submit refused");
    require(wloopProcessEvents(fix.loop, 100) >= 0 && progress.calls == 5,
            "a stop request interrupted the captured deferred suffix");
    require(wloopDeferPending(&progress.item), "the final deferred callback did not publish its next-turn wakeup");
    require(wloopProcessEvents(fix.loop, 0) == 0 && wloopIsQuiescing(fix.loop) && progress.calls == 5,
            "replenished deferred work bypassed the next checkpoint");
    closesocket(peer);
    fixtureCleanup(&fix);
    require(! wloopDeferPending(&progress.item), "quiescence left linked record");
}

static void deferredCount(void *userdata)
{
    ++*(unsigned *) userdata;
}

static void testDeferredBudget(void)
{
    fixture_t fix;
    fixtureInit(&fix, false);
    wloop_deferred_t items[130] = {0};
    unsigned         calls      = 0;
    for (unsigned i = 0; i < ARRAY_SIZE(items); ++i)
        require(wloopDefer(fix.loop, &items[i], deferredCount, &calls), "budget submit refused");
    require(wloopDeferCancel(fix.loop, &items[1]), "cancel before capture refused");
    require(! wloopDeferPending(&items[1]), "canceled record remained queued");
    require(wloopProcessEvents(fix.loop, 100) == 64 && calls == 64, "first batch exceeded budget");
    require(wloopDeferPending(&items[65]), "budget suffix disappeared");
    require(wloopDefer(fix.loop, &items[1], deferredCount, &calls), "reused record refused");
    require(wloopProcessEvents(fix.loop, 100) == 64 && calls == 128, "second batch exceeded budget");
    require(wloopDeferPending(&items[1]), "new work overtook captured suffix");
    require(wloopProcessEvents(fix.loop, 100) == 1 && calls == 129, "old suffix lost");
    require(wloopProcessEvents(fix.loop, 100) == 1 && calls == 130, "new snapshot lost");
    require(sleep_calls == 0, "pending batch slept");
    fixtureCleanup(&fix);
}

static void deferFromTimer(wtimer_t *timer)
{
    deferred_probe_t *probe = weventGetUserdata(timer);
    require(wloopDefer(probe->loop, &probe->last, deferredLast, probe), "timer submit refused");
    require(probe->count == 0, "timer continuation ran inline");
}

static void testDeferredFromTimer(void)
{
    fixture_t fix;
    fixtureInit(&fix, false);
    deferred_probe_t probe = {.loop = fix.loop};
    wtimer_t        *timer = wtimerAddDeadline(fix.loop, deferFromTimer, 1);
    require(timer != NULL, "timer setup refused");
    weventSetUserData(timer, &probe);
    clock_us += 2000;
    require(wloopProcessEvents(fix.loop, 0) == 1 && probe.count == 0, "timer extended current snapshot");
    require(wloopProcessEvents(fix.loop, 100) == 1 && probe.count == 1, "timer continuation missed next turn");
    fixtureCleanup(&fix);
}

static void testDeferredLoopFailure(void)
{
    fixture_t fix;
    fixtureInit(&fix, true);
    deferred_probe_t probe = {.loop = fix.loop};
    require(wloopDefer(fix.loop, &probe.last, deferredLast, &probe), "backend failure submit refused");
    fail_poll = true;
    require(wloopProcessEvents(fix.loop, 100) == kWLoopRunErrorBackend, "deferred masked backend failure");
    require(probe.count == 0 && wloopDeferPending(&probe.last), "work delivered after backend failure");
    fixtureCleanup(&fix);
    require(! wloopDeferPending(&probe.last), "backend failure cleanup left record linked");
}

static void retireWakeReader(wloop_t *loop)
{
    wio_t *reader = wioGet(loop, loop->eventfds[0]);
    require(reader != NULL && wioClose(reader) == 0, "could not retire the registered wake reader");
    require(! loop->wake_reader_registered, "wake reader remained registered after close");
}

static void retireWakeReaderFromControl(wevent_t *event)
{
    retireWakeReader(event->loop);
}

static void retireWakeReaderFromDeferred(void *userdata)
{
    retireWakeReader(userdata);
}

static void testDeferredWakeReaderLoss(bool during_deferred)
{
    fixture_t fix;
    fixtureInit(&fix, true);
    atomicStoreExplicit(&fix.loop->status, WLOOP_STATUS_STOP, memory_order_relaxed);

    wloop_deferred_t retire = {0};
    if (during_deferred)
    {
        require(wloopDefer(fix.loop, &retire, retireWakeReaderFromDeferred, fix.loop),
                "reader retirement submit refused");
    }
    else
    {
        wevent_t event = {.cb = retireWakeReaderFromControl};
        require(wloopPostControlEvent(fix.loop, &event), "reader retirement control event refused");
    }

    deferred_probe_t probe = {.loop = fix.loop};
    require(wloopDefer(fix.loop, &probe.last, deferredLast, &probe), "wake loss probe submit refused");
    require(wloopRun(fix.loop) == kWLoopRunErrorBackend, "wake reader loss did not report a backend failure");
    require(! wloopDeferPending(&retire), "reader retirement did not dispatch");
    require(probe.count == 0 && wloopDeferPending(&probe.last), "deferred work dispatched after wake reader loss");
    require(wloopDeferCancel(fix.loop, &probe.last), "wake failure suffix could not be canceled");
    require(! wloopRequestQuiesce(fix.loop) && wloopQuiesceRequested(fix.loop),
            "wake loss disrupted shutdown admission");
    fixtureCleanup(&fix);
}

static void stopFromDeferred(void *userdata)
{
    wloop_t *loop = userdata;
    require(wloopStop(loop) == 0 && wloopQuiesceRequested(loop), "standalone callback could not stop its loop");
}

static void testDeferredStandaloneStep(void)
{
    wloop_t         *loop  = wloopCreate(0, NULL, 0);
    deferred_probe_t probe = {.loop = loop};
    require(wloopDefer(loop, &probe.last, deferredLast, &probe) && probe.count == 0, "standalone submit did not queue");
    require(wloopProcessEvents(loop, 0) == 1 && probe.count == 1 && ! wloopDeferPending(&probe.last),
            "standalone single-step did not deliver deferred work");
    require(wloopStatus(loop) == WLOOP_STATUS_STOP, "standalone step left the loop running");

    require(wloopDefer(loop, &probe.first, stopFromDeferred, loop), "standalone stop submit refused");
    require(wloopDefer(loop, &probe.last, deferredLast, &probe), "standalone suffix submit refused");
    require(wloopProcessEvents(loop, 0) == 2 && probe.count == 2 && ! wloopDeferPending(&probe.last) &&
                ! wloopIsQuiescing(loop),
            "standalone step did not complete its final captured suffix");
    require(wloopDefer(loop, &probe.first, deferredLast, &probe),
            "a standalone request closed admission before the next checkpoint");
    require(wloopProcessEvents(loop, 0) == 0 && probe.count == 2 && wloopDeferPending(&probe.first) &&
                wloopIsQuiescing(loop),
            "standalone step dispatched after observing its pending request");
    require(! wloopDefer(loop, &probe.last, deferredLast, &probe), "standalone submit passed effective quiescence");
    wloopDestroy(&loop);
    require(! wloopDeferPending(&probe.first), "standalone destroy left suppressed work linked");
}

static void testDeferredStandaloneDestroy(void)
{
    wloop_t         *loop  = wloopCreate(0, NULL, 0);
    deferred_probe_t probe = {.loop = loop};
    require(wloopDefer(loop, &probe.last, deferredLast, &probe), "standalone defer refused");
    wloopDestroy(&loop);
    require(! wloopDeferPending(&probe.last) && probe.count == 0, "standalone destroy delivered or leaked wakeup");
}

static void testDeferredRunMode(void)
{
    fixture_t fix;
    fixtureInit(&fix, true);
    deferred_probe_t probe = {.loop = fix.loop};
    fix.loop->flags        = WLOOP_FLAG_QUIT_WHEN_NO_ACTIVE_EVENTS | WLOOP_FLAG_RUN_ONCE;
    atomicStoreExplicit(&fix.loop->status, WLOOP_STATUS_STOP, memory_order_relaxed);
    require(wloopDefer(fix.loop, &probe.last, deferredLast, &probe), "run-mode defer refused");
    require(wloopRun(fix.loop) == kWLoopRunNoEvents && probe.count == 1,
            "pending work did not keep run-once loop alive");
    fixtureCleanup(&fix);
}

int main(void)
{
    testCaseSet("wloop_timer_fairness_test");
    testDeferredForeignAbort();
    testDeferredDetachedWorkerAbort();
    testOverdueProgress(false);
    testOverdueProgress(true);
    const int64_t offsets[] = {-1000, 0, 2500, 250000};
    const int     waits[]   = {0, 0, 3, 100};
    for (unsigned int realtime = 0; realtime < 2; ++realtime)
    {
        for (unsigned int with_io = 0; with_io < 2; ++with_io)
        {
            for (size_t i = 0; i < ARRAY_SIZE(offsets); ++i)
            {
                testWaitSelection(realtime != 0, with_io != 0, offsets[i], waits[i]);
            }
        }
    }
    testOverdueBackendError();
    testDeferredSnapshot();
    testDeferredProgress();
    testDeferredBudget();
    testDeferredFromTimer();
    testDeferredLoopFailure();
    testDeferredWakeReaderLoss(false);
    testDeferredWakeReaderLoss(true);
    testDeferredStandaloneStep();
    testDeferredStandaloneDestroy();
    testDeferredRunMode();
    return 0;
}
