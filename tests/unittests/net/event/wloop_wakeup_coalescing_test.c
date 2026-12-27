/*
 * Covers: wloop wakeup coalescing.
 * Cases: testDescriptorConfigurationAndCoalescing, testWakeWriteErrors,
 * testDescriptorConfigurationFailure, testDescriptorRegistrationRejection,
 * testStopPublicationAfterWakeFailure, owner preparation and startup failure, testManyPostsBeforeRun,
 * testChunkedControlBeforeNormalFIFO,
 * testChunkedNormalTurnCompletes; the driver lists the remaining cases
 * CTest: waterwall.wloop_wakeup_pipe; waterwall.wloop_wakeup_socketpair
 */
#include "wevent.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
/*
 * Forced-backend coverage for the event-loop wake channel. CMake builds this
 * source once with the pipe backend and once with the socketpair backend.
 */

#include "wloop_internal.h"
#include "wwapi.h"

#include "fixtures/worker_registry_fixture.h"
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

#define MANY_PRESTART_EVENTS 20000U
#define RECURSIVE_EVENTS     1000U
#define PRODUCER_COUNT       4U
#define EVENTS_PER_PRODUCER  2000U
#define REPEATED_STOPS       50000U

typedef struct env_s
{
    master_pool_t             *large_master;
    master_pool_t             *small_master;
    master_pool_t             *medium_master;
    master_pool_t             *splice_master;
    master_pool_t             *wio_master;
    threadsafe_generic_pool_t *wio_pool;
    threadsafe_generic_pool_t *wio_pools[1];
} env_t;

typedef struct loop_runner_s
{
    wloop_t       *loop;
    buffer_pool_t *pool;
    wthread_t      thread;
    atomic_bool    running;
    atomic_bool    finished;
    int            result;
} loop_runner_t;


static void envSetup(env_t *env)
{
    env->large_master = masterpoolCreateWithCapacity(64);
    env->small_master = masterpoolCreateWithCapacity(64);
    env->medium_master = masterpoolCreateWithCapacity(64);
    env->splice_master = masterpoolCreateWithCapacity(64);
    env->wio_master   = masterpoolCreateWithCapacity(64);
    env->wio_pool     = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wio_master, sizeof(wio_t), 64);
    env->wio_pools[0] = env->wio_pool;

    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;
    testWorkerRegistryInstall(&g_test_worker_registry);
    GSTATE.shortcut_wios_pools = env->wio_pools;
    testWorkerBindWID(0);
}

static void envTeardown(env_t *env)
{
    testWorkerUnbindWID();
    GSTATE.flag_initialized = false;
    GSTATE.workers_count    = 0;
    testWorkerRegistryRestore(&g_test_worker_registry);
    GSTATE.shortcut_wios_pools = NULL;
    threadsafegenericpoolDestroy(env->wio_pool);
    masterpoolMakeEmpty(env->wio_master);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolDestroy(env->wio_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
}

static WTHREAD_ROUTINE(loopRunnerMain) // NOLINT
{
    loop_runner_t *runner = userdata;

    testWorkerBindWID(0);
    atomicStoreExplicit(&runner->running, true, memory_order_release);
    runner->result = wloopRun(runner->loop);
    atomicStoreExplicit(&runner->finished, true, memory_order_release);
    return 0;
}

static void runnerCreate(loop_runner_t *runner, env_t *env)
{
    memoryZero(runner, sizeof(*runner));
    runner->pool = bufferpoolCreate(env->large_master,
                                    env->medium_master,
                                    env->small_master,
                                    64,
                                    8192,
                                    MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                    1024,
                                    8192,
                                    8192);
    runner->loop = wloopCreate(0, runner->pool, 0);
    require(runner->loop != NULL, "failed to create the event loop");
}

static void runnerStart(loop_runner_t *runner)
{
    require(threadCreate(&runner->thread, loopRunnerMain, runner) == kWThreadErrorNone,
            "failed to spawn the loop thread");
}

static void runnerJoin(loop_runner_t *runner)
{
    threadJoin(runner->thread);
}

static void runnerDestroy(loop_runner_t *runner)
{
    wloopDestroy(&runner->loop);
    bufferpoolDestroy(runner->pool);
    runner->pool = NULL;
}

static bool waitForFlag(atomic_bool *flag, unsigned int timeout_ms)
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

static int countOpenDescriptors(void)
{
    DIR           *directory = opendir("/proc/self/fd");
    struct dirent *entry;
    int            count = 0;

    require(directory != NULL, "failed to inspect open descriptors");
    while ((entry = readdir(directory)) != NULL)
    {
        if (entry->d_name[0] != '.')
        {
            ++count;
        }
    }
    closedir(directory);
    return count;
}

static void postEvent(wloop_t *loop, wevent_cb callback, void *userdata, uintptr_t id)
{
    wevent_t event;

    memoryZero(&event, sizeof(event));
    event.cb       = callback;
    event.userdata = userdata;
    event.privdata = (void *) id;
    require(wloopPostEvent(loop, &event), "custom event post was rejected");
}

static void testDescriptorConfigurationAndCoalescing(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

#ifdef WLOOP_TEST_PIPE_BACKEND
    require(wloopTestWakeBackend() == kWLoopTestWakeBackendPipe, "test did not select the pipe wake backend");
#else
    require(wloopTestWakeBackend() == kWLoopTestWakeBackendSocketPair,
            "test did not select the socketpair wake backend");
#endif

    uint64_t attempts_before = wloopTestWakeWriteAttempts();
    postEvent(runner.loop, NULL, NULL, 0);

    require(runner.loop->eventfds[0] >= 0 && runner.loop->eventfds[1] >= 0, "wake descriptors were not created");
    require(wloopPrepareWakeup(runner.loop), "wake descriptor registration failed");
    wio_t *reader = wioGet(runner.loop, runner.loop->eventfds[0]);
#ifdef WLOOP_TEST_PIPE_BACKEND
    require(reader != NULL && wioGetType(reader) == WIO_TYPE_FILE, "pipe assigned socket read semantics");
#else
    require(reader != NULL && wioGetType(reader) == WIO_TYPE_TCP, "socketpair assigned file read semantics");
#endif
    for (size_t i = 0; i < 2; ++i)
    {
        int status_flags = fcntl(runner.loop->eventfds[i], F_GETFL, 0);
        int fd_flags     = fcntl(runner.loop->eventfds[i], F_GETFD, 0);
        require(status_flags >= 0 && (status_flags & O_NONBLOCK) != 0, "wake descriptor is blocking");
        require(fd_flags >= 0 && (fd_flags & FD_CLOEXEC) != 0, "wake descriptor is not close-on-exec");
    }

    postEvent(runner.loop, NULL, NULL, 1);
    require(wloopTestWakeupPending(runner.loop), "accepted events did not leave an armed wake");
    require(wloopTestWakeWriteAttempts() - attempts_before == 1,
            "posts covered by one pending batch emitted multiple wake tokens");

    require(wloopRequestQuiesce(runner.loop), "stop request was not covered by the existing event wake");
    require(wloopTestWakeWriteAttempts() - attempts_before == 1,
            "stop request emitted a token despite an already-pending event wake");

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "pre-start stop request was not honored");
    runnerJoin(&runner);
    runnerDestroy(&runner);
}

static void testWakeWriteErrors(env_t *env)
{
    loop_runner_t runner;
    uint64_t      attempts_before;

    runnerCreate(&runner, env);
    attempts_before = wloopTestWakeWriteAttempts();
    wloopTestSetNextWakeWriteError(EINTR);
    postEvent(runner.loop, NULL, NULL, 0);
    require(wloopTestWakeWriteAttempts() - attempts_before == 2, "interrupted wake write was not retried once");
    require(runner.loop->custom_events.size == 1, "event was lost after an interrupted wake write");
    runnerDestroy(&runner);

    runnerCreate(&runner, env);
    attempts_before = wloopTestWakeWriteAttempts();
    wloopTestSetNextWakeWriteError(EAGAIN);
    postEvent(runner.loop, NULL, NULL, 0);
    require(wloopTestWakeWriteAttempts() - attempts_before == 1, "would-block wake write was unexpectedly retried");
    require(wloopTestWakeupPending(runner.loop), "would-block wake write did not arm the wake state");
    require(runner.loop->custom_events.size == 1, "would-block wake write did not accept the covered event");
    runnerDestroy(&runner);

    runnerCreate(&runner, env);
    attempts_before = wloopTestWakeWriteAttempts();
    wloopTestSetNextWakeWriteError(EIO);
    wevent_t event;
    memoryZero(&event, sizeof(event));
    require(! wloopPostEvent(runner.loop, &event), "hard wake error accepted a custom event");
    require(wloopTestWakeWriteAttempts() - attempts_before == 1, "hard wake error had an unexpected retry");
    require(! wloopTestWakeupPending(runner.loop), "hard wake error armed the wake state");
    require(runner.loop->custom_events.size == 0, "hard wake error queued a custom event");
    postEvent(runner.loop, NULL, NULL, 0);
    require(runner.loop->custom_events.size == 1, "wake channel did not recover after a hard write error");
    runnerDestroy(&runner);
}

static void testDescriptorConfigurationFailure(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    const int descriptors_before = countOpenDescriptors();
    wloopTestSetNextWakeConfigError(EIO);

    wevent_t event;
    memoryZero(&event, sizeof(event));
    require(! wloopPostEvent(runner.loop, &event), "descriptor configuration failure accepted an event");
    require(runner.loop->eventfds[0] == -1 && runner.loop->eventfds[1] == -1,
            "descriptor configuration failure retained a wake endpoint");
    require(runner.loop->custom_events.size == 0, "descriptor configuration failure queued an event");
    require(! wloopTestWakeupPending(runner.loop), "descriptor configuration failure armed the wake state");
    require(countOpenDescriptors() == descriptors_before, "descriptor configuration failure leaked an endpoint");

    postEvent(runner.loop, NULL, NULL, 0);
    runnerDestroy(&runner);
}

static void testDescriptorRegistrationRejection(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    const int descriptors_before = countOpenDescriptors();
    wloopTestRejectNextWakeRegistration();

    wevent_t event;
    memoryZero(&event, sizeof(event));
    require(! wloopPostEvent(runner.loop, &event), "descriptor registration rejection accepted an event");
    require(runner.loop->eventfds[0] == -1 && runner.loop->eventfds[1] == -1,
            "descriptor registration rejection retained a wake endpoint");
    require(runner.loop->custom_events.size == 0, "descriptor registration rejection queued an event");
    require(! wloopTestWakeupPending(runner.loop), "descriptor registration rejection armed the wake state");
    require(countOpenDescriptors() == descriptors_before, "descriptor registration rejection leaked an endpoint");

    postEvent(runner.loop, NULL, NULL, 0);
    runnerDestroy(&runner);
}

static void testOwnerPreparesWakeWithoutPosting(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    const int descriptors_before = countOpenDescriptors();

    wloopTestSetNextWakeConfigError(EIO);
    require(! wloopPrepareWakeup(runner.loop), "owner preparation accepted a wake configuration failure");
    wloopTestRejectNextWakeRegistration();
    require(! wloopPrepareWakeup(runner.loop), "owner preparation accepted a wake registration refusal");
    require(runner.loop->eventfds[0] == -1 && runner.loop->eventfds[1] == -1 &&
                countOpenDescriptors() == descriptors_before && runner.loop->intern_nevents == 0,
            "failed owner preparation retained a descriptor or internal watcher");

    const uint64_t writes_before = wloopTestWakeWriteAttempts();
    require(wloopPrepareWakeup(runner.loop), "owner wake preparation could not retry before startup");
    const int read_fd  = runner.loop->eventfds[0];
    const int write_fd = runner.loop->eventfds[1];
    require(read_fd >= 0 && write_fd >= 0 && wloopPrepareWakeup(runner.loop) && runner.loop->eventfds[0] == read_fd &&
                runner.loop->eventfds[1] == write_fd && runner.loop->intern_nevents == 1 &&
                runner.loop->custom_events.size == 0 && ! wloopTestWakeupPending(runner.loop) &&
                wloopTestWakeWriteAttempts() == writes_before,
            "owner preparation duplicated its watcher or published a wake or event");

    require(wloopRequestQuiesce(runner.loop), "pre-run stop could not use the prepared channel");
    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "the owner did not honor a stop sent on the prepared channel");
    runnerJoin(&runner);
    require(runner.result == kWLoopRunQuiesced && runner.loop->eventfds[0] == read_fd &&
                runner.loop->eventfds[1] == write_fd,
            "the loop recreated the prepared wake channel during startup");
    runnerDestroy(&runner);
    require(countOpenDescriptors() == descriptors_before, "prepared wake channel leaked descriptors at teardown");
}

static void testPostingCannotPrepareWakeAfterRunFailure(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    const int descriptors_before = countOpenDescriptors();
    wloopTestRejectNextWakeRegistration();
    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "the owner did not return after wake preparation failed");
    runnerJoin(&runner);
    require(runner.result == kWLoopRunErrorWakeupInit, "wake registration failure did not reach the loop runner");

    wevent_t event = {0};
    require(! wloopPostEvent(runner.loop, &event) && ! wloopPostControlEvent(runner.loop, &event),
            "a producer recreated a missing wake channel after dispatch startup");
    require(! wloopRequestQuiesce(runner.loop) && wloopQuiesceRequested(runner.loop) &&
                wloopRequestQuiesce(runner.loop),
            "a missing wake channel did not preserve degraded and repeated request semantics");
    require(runner.loop->eventfds[0] == -1 && runner.loop->eventfds[1] == -1 &&
                countOpenDescriptors() == descriptors_before && runner.loop->intern_nevents == 0 &&
                runner.loop->custom_events.size == 0 && runner.loop->control_events.size == 0 &&
                ! wloopTestWakeupPending(runner.loop),
            "a failed dispatch startup or producer retry published descriptors, watchers, a wake, or queued work");
    wloopQuiesceNormalWork(runner.loop);
    runnerDestroy(&runner);
}

static void countTimerDispatch(wtimer_t *timer)
{
    unsigned int *callbacks = weventGetUserdata(timer);
    ++*callbacks;
}

static void testTimerOnlyDirectStepWithBufferPool(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    atomicStoreExplicit(&runner.loop->status, WLOOP_STATUS_RUNNING, memory_order_relaxed);
    GSTATE.shortcut_wios_pools      = NULL;
    const int    descriptors_before = countOpenDescriptors();
    unsigned int callbacks          = 0;
    wtimer_t    *timer              = wtimerAdd(runner.loop, countTimerDispatch, 1, 1);
    require(timer != NULL, "timer-only loop could not arm a timer");
    weventSetUserData(timer, &callbacks);

    wevent_t event = {0};
    require(! wloopPostEvent(runner.loop, &event), "timer-only loop accepted a post without WIO resources");
    require(wloopProcessEvents(runner.loop, 100) >= 0 && callbacks == 1 && wloopNTimers(runner.loop) == 0,
            "timer-only step did not dispatch and release its timer");
    require(countOpenDescriptors() == descriptors_before && runner.loop->intern_nevents == 0,
            "timer-only loop created a wake channel");
    runnerDestroy(&runner);
    GSTATE.shortcut_wios_pools = env->wio_pools;
}

static void testOwnerCanRetryDirectStepWakePreparation(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    const int descriptors_before = countOpenDescriptors();

    wloopTestRejectNextWakeRegistration();
    require(wloopProcessEvents(runner.loop, 0) == kWLoopRunErrorWakeupInit,
            "direct dispatch did not report its initial wake registration failure");
    wevent_t event = {0};
    require(! wloopPostEvent(runner.loop, &event) && countOpenDescriptors() == descriptors_before,
            "posting reopened the missing channel after direct dispatch began");

    require(wloopProcessEvents(runner.loop, 0) == 0 && runner.loop->eventfds[0] >= 0 && runner.loop->eventfds[1] >= 0 &&
                runner.loop->intern_nevents == 1,
            "a later owner dispatch step did not prepare a single wake channel");
    require(wloopPostEvent(runner.loop, &event) && wloopRequestQuiesce(runner.loop),
            "owner wake retry did not restore posting and stop progress");
    wloopQuiesceNormalWork(runner.loop);
    runnerDestroy(&runner);
    require(countOpenDescriptors() == descriptors_before, "retried wake preparation leaked descriptors");
}

static void releasePendingWatcher(wio_t *io)
{
    const int fd    = wioGetFD(io);
    wloop_t  *loop  = io->loop;
    wevent_t  stale = wioMakeDeferredEvent(io, NULL);
    stale.loop      = loop;
    require(io->pending && wioGet(loop, fd) == NULL, "pending borrowed watcher admitted a second owner");
    wClose(loop, fd);
    require(wioIsOpened(io), "ordinary descriptor cleanup retired a borrowed watcher");
    wioReleaseNoClose(io);
    require(! wioExists(loop, fd) && fcntl(fd, F_GETFD) != -1, "watcher release kept its slot or closed the fd");
    wio_t *replacement = wioGetBorrowed(loop, fd);
    require(replacement != NULL && replacement != io && wioResolveDeferredEvent(&stale) == NULL,
            "the prior pending node or generation reached a replacement watcher");
    char byte;
    require(read(fd, &byte, 1) == 1 && byte == 'b', "borrowed descriptor lost its data");
    wioSetContext(replacement, loop);
}

static void testPendingWatcherRelease(env_t *env)
{
    const int     descriptors_before = countOpenDescriptors();
    const size_t  checked_out        = masterpoolGetCheckedOut(env->wio_master);
    loop_runner_t runner;
    runnerCreate(&runner, env);
    int fds[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "could not create borrowed socketpair");
    wio_t *watcher = wioGetBorrowed(runner.loop, fds[0]);
    require(watcher && wioAdd(watcher, releasePendingWatcher, WW_READ) == 0 && write(fds[1], "b", 1) == 1 &&
                wloopProcessEvents(runner.loop, 0) > 0,
            "missing borrowed watcher callback");
    require(wioExists(runner.loop, fds[0]) && wioGetContext(runner.loop->ios.ptr[fds[0]]) == runner.loop,
            "old pending release removed the replacement");
    runnerDestroy(&runner);
    require(fcntl(fds[0], F_GETFD) != -1, "loop destruction closed an external descriptor");
    close(fds[0]);
    close(fds[1]);
    require(masterpoolGetCheckedOut(env->wio_master) == checked_out && countOpenDescriptors() == descriptors_before,
            "pending watcher leaked a wrapper or descriptor");
}

typedef struct
{
    wio_t   *first, *second;
    unsigned controls, notifications;
    bool     notifying;
} close_obligation_t;

static void observeCloseObligation(wio_t *io)
{
    close_obligation_t *trace = wioGetContext(io);
    require(trace->controls == 1 && ! wloopCurrentThreadInNormalCallback(io->loop) && wioIsClosed(io) &&
                wioExists(io->loop, io->fd),
            "close missed its control callback or lost its descriptor");
    if (trace->notifications++ == 0)
    {
        require(io == trace->first, "wrong first terminal WIO");
        trace->notifying    = true;
        const int second_fd = wioGetFD(trace->second);
        wioClose(trace->second);
        trace->notifying = false;
        require(trace->notifications == 2 && ! wioExists(io->loop, second_fd) && wioExists(io->loop, io->fd),
                "nested close did not release only the second descriptor");
    }
    else
        require(trace->notifying && io == trace->second && trace->notifications == 2, "wrong cascaded terminal WIO");
}

static void closeInControl(wevent_t *ev)
{
    close_obligation_t *trace = weventGetUserdata(ev);
    require(! wloopCurrentThreadInNormalCallback(ev->loop), "control retained normal authority");
    if (trace->controls++ == 0)
        wioClose(trace->first);
    require(trace->notifications == 2, "control cleanup did not close both sockets synchronously");
}

static void postCloseObligation(wloop_t *loop, close_obligation_t *trace)
{
    int fds[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "could not create control socketpair");
    trace->first  = wioGet(loop, fds[0]);
    trace->second = wioGet(loop, fds[1]);
    require(trace->first && trace->second, "missing control sockets");
    wioSetCallBackClose(trace->first, observeCloseObligation);
    wioSetCallBackClose(trace->second, observeCloseObligation);
    wioSetContext(trace->first, trace);
    wioSetContext(trace->second, trace);
    wevent_t event = {.cb = closeInControl, .userdata = trace};
    require(wloopPostControlEvent(loop, &event) && wloopPostControlEvent(loop, &event), "control post failed");
}

static void testUnpolledControlClose(env_t *env)
{
    const int     descriptors_before = countOpenDescriptors();
    loop_runner_t runner;
    runnerCreate(&runner, env);
    close_obligation_t trace = {0};
    postCloseObligation(runner.loop, &trace);
    runnerDestroy(&runner);
    require(trace.controls == 2 && trace.notifications == 2 && countOpenDescriptors() == descriptors_before,
            "destruction lost mandatory close obligations");
}

static void closeWakeReaderDuringDispatch(wevent_t *event)
{
    wloop_t *loop = event->loop;
    postEvent(loop, NULL, NULL, 0);
    wio_t *reader = wioGet(loop, loop->eventfds[0]);
    require(reader != NULL && wioClose(reader) == 0, "could not close the live wake reader");
}

static void testClosingWakeReaderInvalidatesWriter(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    const int descriptors_before = countOpenDescriptors();
    require(wloopPrepareWakeup(runner.loop), "could not prepare wake dispatch");
    const int read_fd  = runner.loop->eventfds[0];
    const int write_fd = runner.loop->eventfds[1];
    close_obligation_t trace    = {0};
    postCloseObligation(runner.loop, &trace);
    postEvent(runner.loop, closeWakeReaderDuringDispatch, NULL, 0);
    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "the owner kept polling after losing the wake reader");
    runnerJoin(&runner);
    require(trace.controls == 2 && trace.notifications == 2,
            "backend failure lost the control batch close obligations");
    require(runner.result == kWLoopRunErrorBackend, "permanent wake loss did not report a backend failure");
    require(fcntl(read_fd, F_GETFD) == -1 && errno == EBADF && fcntl(write_fd, F_GETFD) == -1 && errno == EBADF,
            "closing the wake reader retained a descriptor");
    require(runner.loop->eventfds[0] == -1 && runner.loop->eventfds[1] == -1 && runner.loop->nios == 0 &&
                ! wloopTestWakeupPending(runner.loop),
            "closing the wake reader retained published wake state");

    wevent_t event = {0};
    require(! wloopPostEvent(runner.loop, &event) && ! wloopPostControlEvent(runner.loop, &event) &&
                runner.loop->custom_events.size == 1 && runner.loop->control_events.size == 0,
            "a producer accepted new work without a wake reader");
    require(! wloopRequestQuiesce(runner.loop) && wloopQuiesceRequested(runner.loop),
            "missing wake did not preserve the stop request");
    wloopQuiesceNormalWork(runner.loop);
    runnerDestroy(&runner);
    require(countOpenDescriptors() == descriptors_before, "wake reader close leaked descriptors");
}

static void testStopPublicationAfterWakeFailure(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    uint64_t attempts_before = wloopTestWakeWriteAttempts();
    wloopTestSetNextWakeWriteError(EIO);
    require(! wloopRequestQuiesce(runner.loop), "hard wake error was reported as an immediate stop wake");
    require(wloopQuiesceRequested(runner.loop), "hard wake error retracted the level-triggered stop condition");
    require(wloopTestWakeWriteAttempts() - attempts_before == 1, "failed stop wake had an unexpected retry");

    for (size_t i = 0; i < REPEATED_STOPS; ++i)
    {
        require(wloopRequestQuiesce(runner.loop), "repeated published stop request failed");
    }
    require(wloopTestWakeWriteAttempts() - attempts_before == 1, "repeated stop requests emitted more wake tokens");

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "published stop was not honored after its immediate wake failed");
    runnerJoin(&runner);
    runnerDestroy(&runner);
}

typedef struct ordered_delivery_s
{
    wloop_t *loop;
    size_t   next;
    size_t   total;
    bool     failed;
} ordered_delivery_t;

static void orderedDeliveryCallback(wevent_t *event)
{
    ordered_delivery_t *delivery = event->userdata;
    size_t              id       = (size_t) (uintptr_t) event->privdata;

    if (id != delivery->next)
    {
        delivery->failed = true;
    }
    ++delivery->next;
    if (delivery->next == delivery->total)
    {
        require(wloopRequestQuiesce(delivery->loop), "final ordered callback could not request a stop");
    }
}

static void testManyPostsBeforeRun(env_t *env)
{
    loop_runner_t      runner;
    ordered_delivery_t delivery;
    runnerCreate(&runner, env);

    memoryZero(&delivery, sizeof(delivery));
    delivery.loop  = runner.loop;
    delivery.total = MANY_PRESTART_EVENTS;

    uint64_t attempts_before = wloopTestWakeWriteAttempts();
    for (size_t i = 0; i < delivery.total; ++i)
    {
        postEvent(runner.loop, orderedDeliveryCallback, &delivery, i);
    }
    require(wloopTestWakeWriteAttempts() - attempts_before == 1,
            "many pre-start posts were not covered by one coalesced wake");

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 5000), "loop did not deliver the pre-start event batch");
    runnerJoin(&runner);

    require(! delivery.failed, "pre-start event batch was not delivered in FIFO order");
    require(delivery.next == delivery.total, "pre-start event batch lost callbacks");
    runnerDestroy(&runner);
}

enum
{
    kChunkedWakeEvents = 80,
};

typedef struct chunked_wake_probe_s
{
    wloop_t *loop;
    size_t   controls;
    size_t   normals;
    bool     failed;
} chunked_wake_probe_t;

static void chunkedWakeControlCallback(wevent_t *event)
{
    chunked_wake_probe_t *probe = event->userdata;
    const size_t          id    = (size_t) (uintptr_t) event->privdata;
    if (id != probe->controls || probe->normals != 0)
    {
        probe->failed = true;
    }
    ++probe->controls;
}

static void chunkedWakeNormalCallback(wevent_t *event)
{
    chunked_wake_probe_t *probe = event->userdata;
    const size_t          id    = (size_t) (uintptr_t) event->privdata;
    if (id != probe->normals || probe->controls != kChunkedWakeEvents)
    {
        probe->failed = true;
    }
    ++probe->normals;
    if (probe->normals == kChunkedWakeEvents)
    {
        require(wloopRequestQuiesce(probe->loop), "chunked wake ordering callback could not stop the loop");
    }
}

static void testChunkedControlBeforeNormalFIFO(env_t *env)
{
    loop_runner_t        runner;
    chunked_wake_probe_t probe;
    runnerCreate(&runner, env);

    memoryZero(&probe, sizeof(probe));
    probe.loop = runner.loop;
    for (size_t id = 0; id < kChunkedWakeEvents; ++id)
    {
        postEvent(runner.loop, chunkedWakeNormalCallback, &probe, id);
    }
    for (size_t id = 0; id < kChunkedWakeEvents; ++id)
    {
        wevent_t event;
        memoryZero(&event, sizeof(event));
        event.cb       = chunkedWakeControlCallback;
        event.userdata = &probe;
        event.privdata = (void *) id;
        require(wloopPostControlEvent(runner.loop, &event), "chunked control event post was rejected");
    }

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 5000), "chunked control/normal wake batch did not finish");
    runnerJoin(&runner);
    require(! probe.failed, "forced wake backend broke chunked control-before-normal FIFO ordering");
    require(probe.controls == kChunkedWakeEvents && probe.normals == kChunkedWakeEvents,
            "forced wake backend lost a chunked control or normal event");
    runnerDestroy(&runner);
}

typedef struct chunked_wake_close_probe_s
{
    wloop_t *loop;
    size_t   stopper;
    size_t   runs;
    bool     failed;
} chunked_wake_close_probe_t;

static void chunkedWakeCloseCallback(wevent_t *event)
{
    chunked_wake_close_probe_t *probe = event->userdata;
    const size_t                id    = (size_t) (uintptr_t) event->privdata;
    if (id != probe->runs)
    {
        probe->failed = true;
    }
    ++probe->runs;
    if (id == probe->stopper)
    {
        require(wloopRequestQuiesce(probe->loop), "chunked wake closure callback could not stop the loop");
    }
}

static void testChunkedNormalTurnCompletes(env_t *env)
{
    const size_t positions[] = {0, 7, 31};
    for (size_t case_index = 0; case_index < ARRAY_SIZE(positions); ++case_index)
    {
        loop_runner_t              runner;
        chunked_wake_close_probe_t probe;
        runnerCreate(&runner, env);

        memoryZero(&probe, sizeof(probe));
        probe.loop    = runner.loop;
        probe.stopper = positions[case_index];
        for (size_t id = 0; id < kChunkedWakeEvents; ++id)
        {
            postEvent(runner.loop, chunkedWakeCloseCallback, &probe, id);
        }

        runnerStart(&runner);
        require(waitForFlag(&runner.finished, 5000), "chunked normal closure wake batch did not finish");
        runnerJoin(&runner);
        require(! probe.failed, "forced wake backend changed FIFO before chunked normal closure");
        require(probe.runs == kChunkedWakeEvents && wloopIsQuiescing(runner.loop),
                "forced wake backend interrupted the admitted batch or missed its next checkpoint");
        runnerDestroy(&runner);
    }
}

static void recursiveDeliveryCallback(wevent_t *event)
{
    ordered_delivery_t *delivery = event->userdata;
    size_t              id       = (size_t) (uintptr_t) event->privdata;

    if (id != delivery->next)
    {
        delivery->failed = true;
    }
    ++delivery->next;

    if (delivery->next < delivery->total)
    {
        postEvent(delivery->loop, recursiveDeliveryCallback, delivery, delivery->next);
    }
    else
    {
        require(wloopRequestQuiesce(delivery->loop), "recursive callback chain could not request a stop");
    }
}

static void testRecursivePosting(env_t *env)
{
    loop_runner_t      runner;
    ordered_delivery_t delivery;
    runnerCreate(&runner, env);

    memoryZero(&delivery, sizeof(delivery));
    delivery.loop  = runner.loop;
    delivery.total = RECURSIVE_EVENTS;
    postEvent(runner.loop, recursiveDeliveryCallback, &delivery, 0);

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 5000), "recursive event chain did not finish");
    runnerJoin(&runner);

    require(! delivery.failed, "recursive event chain was delivered out of order");
    require(delivery.next == delivery.total, "recursive event chain lost callbacks");
    runnerDestroy(&runner);
}

typedef struct batch_delivery_s
{
    wloop_t *loop;
    size_t   stage;
    bool     failed;
} batch_delivery_t;

static void batchDeliveryCallback(wevent_t *event)
{
    batch_delivery_t *delivery = event->userdata;
    size_t            id       = (size_t) (uintptr_t) event->privdata;

    if (id == 0)
    {
        if (delivery->stage != 0 || wloopTestWakeupPending(delivery->loop))
        {
            delivery->failed = true;
        }
        delivery->stage = 1;
        postEvent(delivery->loop, batchDeliveryCallback, delivery, 2);
        return;
    }

    if (id == 1)
    {
        if (delivery->stage != 1 || ! wloopTestWakeupPending(delivery->loop))
        {
            delivery->failed = true;
        }
        delivery->stage = 2;
        return;
    }

    if (id != 2 || delivery->stage != 2 || wloopTestWakeupPending(delivery->loop))
    {
        delivery->failed = true;
    }
    delivery->stage = 3;
    require(wloopRequestQuiesce(delivery->loop), "subsequent wake batch could not request a stop");
}

static void testPostDuringCallbackUsesNextBatch(env_t *env)
{
    loop_runner_t    runner;
    batch_delivery_t delivery;
    runnerCreate(&runner, env);

    memoryZero(&delivery, sizeof(delivery));
    delivery.loop = runner.loop;
    postEvent(runner.loop, batchDeliveryCallback, &delivery, 0);
    postEvent(runner.loop, batchDeliveryCallback, &delivery, 1);

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "post-during-callback batch did not finish");
    runnerJoin(&runner);

    require(! delivery.failed, "post during callback was consumed by the wrong wake batch");
    require(delivery.stage == 3, "post during callback was not delivered");
    runnerDestroy(&runner);
}

typedef struct concurrent_delivery_s
{
    wloop_t    *loop;
    uint8_t    *seen;
    size_t      total;
    atomic_uint delivered;
    atomic_bool failed;
} concurrent_delivery_t;

typedef struct producer_s
{
    concurrent_delivery_t *delivery;
    size_t                 begin;
    size_t                 count;
    wthread_t              thread;
} producer_t;

static void concurrentDeliveryCallback(wevent_t *event)
{
    concurrent_delivery_t *delivery = event->userdata;
    size_t                 id       = (size_t) (uintptr_t) event->privdata;

    if (id >= delivery->total || delivery->seen[id] != 0)
    {
        atomicStoreExplicit(&delivery->failed, true, memory_order_release);
    }
    else
    {
        delivery->seen[id] = 1;
    }

    unsigned int previous = atomicAddExplicit(&delivery->delivered, 1, memory_order_acq_rel);
    if ((size_t) previous + 1 == delivery->total)
    {
        require(wloopRequestQuiesce(delivery->loop), "concurrent delivery could not request a stop");
    }
}

static WTHREAD_ROUTINE(producerMain) // NOLINT
{
    producer_t *producer = userdata;

    testWorkerBindWID(0);
    for (size_t i = 0; i < producer->count; ++i)
    {
        postEvent(producer->delivery->loop, concurrentDeliveryCallback, producer->delivery, producer->begin + i);
    }
    return 0;
}

static void testConcurrentProducers(env_t *env)
{
    loop_runner_t         runner;
    concurrent_delivery_t delivery;
    producer_t            producers[PRODUCER_COUNT];
    runnerCreate(&runner, env);

    memoryZero(&delivery, sizeof(delivery));
    delivery.loop  = runner.loop;
    delivery.total = PRODUCER_COUNT * EVENTS_PER_PRODUCER;
    delivery.seen  = calloc(delivery.total, sizeof(*delivery.seen));
    require(delivery.seen != NULL, "failed to allocate concurrent delivery bitmap");

    runnerStart(&runner);
    require(waitForFlag(&runner.running, 2000), "loop did not start for concurrent producers");

    for (size_t i = 0; i < PRODUCER_COUNT; ++i)
    {
        producers[i].delivery = &delivery;
        producers[i].begin    = i * EVENTS_PER_PRODUCER;
        producers[i].count    = EVENTS_PER_PRODUCER;
        require(threadCreate(&producers[i].thread, producerMain, &producers[i]) == kWThreadErrorNone,
                "failed to start an event producer");
    }
    for (size_t i = 0; i < PRODUCER_COUNT; ++i)
    {
        threadJoin(producers[i].thread);
    }

    require(waitForFlag(&runner.finished, 5000), "loop did not deliver all concurrently posted events");
    runnerJoin(&runner);

    require(! atomicLoadExplicit(&delivery.failed, memory_order_acquire),
            "concurrent producers caused a duplicate or invalid delivery");
    require((size_t) atomicLoadExplicit(&delivery.delivered, memory_order_acquire) == delivery.total,
            "concurrent producers lost an accepted event");
    for (size_t i = 0; i < delivery.total; ++i)
    {
        require(delivery.seen[i] == 1, "concurrent producer event was not delivered exactly once");
    }

    free(delivery.seen);
    runnerDestroy(&runner);
}

int main(void)
{
    testCaseSet("wloop_wakeup_coalescing_test");
    env_t env;
    envSetup(&env);

    testDescriptorConfigurationAndCoalescing(&env);
    testWakeWriteErrors(&env);
    testDescriptorConfigurationFailure(&env);
    testDescriptorRegistrationRejection(&env);
    testOwnerPreparesWakeWithoutPosting(&env);
    testPostingCannotPrepareWakeAfterRunFailure(&env);
    testTimerOnlyDirectStepWithBufferPool(&env);
    testOwnerCanRetryDirectStepWakePreparation(&env);
    testPendingWatcherRelease(&env);
    testUnpolledControlClose(&env);
    testClosingWakeReaderInvalidatesWriter(&env);
    testStopPublicationAfterWakeFailure(&env);
    testManyPostsBeforeRun(&env);
    testChunkedControlBeforeNormalFIFO(&env);
    testChunkedNormalTurnCompletes(&env);
    testRecursivePosting(&env);
    testPostDuringCallbackUsesNextBatch(&env);
    testConcurrentProducers(&env);

    envTeardown(&env);
    return 0;
}
