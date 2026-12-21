/*
 * Covers: wloop stop request.
 * Cases: testDirectWriteCallbackAdmission, testCrossLoopCallbackCannotBorrowAdmission,
 * testAcceptedCrossLoopWriteBindsTargetAuthority, testCustomEventAuthorityUsesDestinationLoop,
 * testWakeControlCallbackClearsNormalAuthority, testClosedAdmissionRejectsExistingQueueWrite,
 * admitted writes, timers, idles, watchers and connect settlement after a racing stop request,
 * shared queue closure ordering and wake preparation; the driver lists the remaining cases
 * CTest: waterwall.wloop_stop_request_unit
 * Organization: Turn admission, callback authority and checkpoint quiescence share the same loop
 * runners and wake/control observations. The driver keeps their setup and joins explicit.
 */
#include "wevent.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
/*
 * Event-loop shutdown-control stop request.
 *
 * wloopRequestQuiesce() replaced the cross-thread non-atomic write to
 * wloop_t::flags that worker teardown used to perform. These cases pin the
 * contract it has to satisfy for worker shutdown to be reliable:
 *   - a request from another thread wakes a loop blocked in the poller promptly;
 *   - a request issued before wloopRun() started is still honored;
 *   - large and concurrent repeated request sets coalesce without blocking;
 *   - an existing custom-event wake also covers a stop request;
 *   - the first request may race wake-channel initialization during startup;
 *   - a request racing the loop's own exit is safe.
 */

#include "buffer_pool_internal.h"
#include "fixtures/worker_registry_fixture.h"
#include "wloop_internal.h"
#include "wwapi.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#if defined(OS_LINUX) && defined(EVENT_EPOLL)
#include <sys/epoll.h>
#endif
#if HAVE_EVENTFD
#include <sys/eventfd.h>
#endif

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

#define LARGE_STOP_REQUEST_SET 100000U
#define STOP_REQUEST_THREADS   4U
#define STOPS_PER_THREAD       25000U

typedef struct env_s
{
    master_pool_t             *large_master;
    master_pool_t             *small_master;
    master_pool_t             *medium_master;
    master_pool_t             *splice_master;
    master_pool_t             *wio_master;
    buffer_pool_t             *buffer_pool;
    threadsafe_generic_pool_t *wio_pool;
    threadsafe_generic_pool_t *wio_pools[1];
} env_t;

static wio_t *request_before_write_callback;
void          __real_wloopInvokeWriteCallback(wio_t *io);
void          __wrap_wloopInvokeWriteCallback(wio_t *io);

void __wrap_wloopInvokeWriteCallback(wio_t *io)
{
    if (request_before_write_callback != NULL && io == request_before_write_callback)
    {
        request_before_write_callback = NULL;
        require(wloopCloseNormalAdmission(io->loop), "failed to request shutdown after a completed send");
    }
    __real_wloopInvokeWriteCallback(io);
}

static void envSetup(env_t *env)
{
    env->large_master  = masterpoolCreateWithCapacity(64);
    env->small_master  = masterpoolCreateWithCapacity(64);
    env->medium_master = masterpoolCreateWithCapacity(64);
    env->splice_master = masterpoolCreateWithCapacity(64);
    env->wio_master    = masterpoolCreateWithCapacity(64);
    env->buffer_pool   = bufferpoolCreate(env->large_master,
                                        env->medium_master,
                                        env->small_master,
                                        64,
                                        8192,
                                        MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                        1024,
                                        8192,
                                        8192);
    env->wio_pool      = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wio_master, sizeof(wio_t), 64);
    env->wio_pools[0]  = env->wio_pool;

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
    bufferpoolDestroy(env->buffer_pool);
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

typedef struct loop_runner_s
{
    wloop_t       *loop;
    buffer_pool_t *pool;
    wthread_t      thread;
    atomic_bool    running;
    atomic_bool    finished;
    atomic_bool    start_gate;
    bool           wait_for_start_gate;
    int            result;
} loop_runner_t;

static WTHREAD_ROUTINE(loopRunnerMain) // NOLINT
{
    loop_runner_t *runner = userdata;

    testWorkerBindWID(0);
    atomicStoreExplicit(&runner->running, true, memory_order_release);
    while (runner->wait_for_start_gate && ! atomicLoadExplicit(&runner->start_gate, memory_order_acquire))
    {
    }
    runner->result = wloopRun(runner->loop);
    atomicStoreExplicit(&runner->finished, true, memory_order_release);
    return 0;
}

/*
 * A buffer_pool_t belongs to exactly one thread: it claims whichever thread
 * performs the first buffer operation on it and aborts on any access from
 * another (POOL_THREAD_CHECK, debug builds). Every case here runs its loop on a
 * fresh thread, and wloopRun() takes buffers from the loop's pool, so each
 * runner needs its own pool - sharing one across cases made the second thread
 * trip the check.
 *
 * Creating the pool here on the main thread is safe: nothing touches it until
 * the runner thread's first buffer operation, so the runner is the claimant.
 */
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

// Must run only after runnerJoin(): the pool is released once its owning thread
// is gone, and bufferpoolDestroy() is the one operation that does not claim it.
static void runnerDestroy(loop_runner_t *runner)
{
    wloopDestroy(&runner->loop);
    bufferpoolDestroy(runner->pool);
    runner->pool = NULL;
}

/* Wait up to `timeout_ms` for `flag` to be published. */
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

static bool waitForSemaphore(wsem_t *semaphore)
{
    struct timespec deadline;
    timespec_after(&deadline, 2000);
    int result;
    do
    {
        result = sem_timedwait(semaphore, &deadline);
    } while (result == -1 && errno == EINTR);
    return result == 0;
}

typedef struct request_race_s
{
    wloop_t  *loop;
    wthread_t closer;
    wsem_t    operation_entered;
    wsem_t    request_finished;
    bool      request_result;
    bool      requested_during_operation;
} request_race_t;

static WTHREAD_ROUTINE(operationStopRequesterMain) // NOLINT
{
    request_race_t *race = userdata;
    require(waitForSemaphore(&race->operation_entered), "the owner did not reach the injected boundary");
    race->request_result = wloopCloseNormalAdmission(race->loop);
    semaphorePost(&race->request_finished);
    return 0;
}

static void requestRaceStart(request_race_t *race, wloop_t *loop)
{
    race->loop = loop;
    semaphoreInit(&race->operation_entered, 0);
    semaphoreInit(&race->request_finished, 0);
    require(threadCreate(&race->closer, operationStopRequesterMain, race) == kWThreadErrorNone,
            "failed to start the admission closer");
}

static void waitForRequestDuringOperation(request_race_t *race)
{
    semaphorePost(&race->operation_entered);
    /* On timeout, finish the operation and join so the old mutex implementation fails without a deadlock. */
    race->requested_during_operation = waitForSemaphore(&race->request_finished);
}

static void requestRaceJoin(request_race_t *race)
{
    threadJoin(race->closer);
    semaphoreDestroy(&race->request_finished);
    semaphoreDestroy(&race->operation_entered);
    require(race->requested_during_operation && race->request_result && wloopQuiesceRequested(race->loop) &&
                ! wloopIsQuiescing(race->loop),
            "the stop request did not return while owner publication and admission remained open");
}

static uint32_t largeBufferCacheCount(buffer_pool_t *pool)
{
    uint32_t large_count = 0;
    uint32_t small_count = 0;
    bufferpoolCachedTierCountsForTest(pool, &large_count, &small_count, NULL, NULL);
    discard small_count;
    return large_count;
}

static void warmLargeBufferCache(buffer_pool_t *pool, uint32_t count)
{
    sbuf_t *buffers[4];
    require(count <= ARRAY_SIZE(buffers), "unsupported buffer-cache warm count");
    for (uint32_t i = 0; i < count; ++i)
    {
        buffers[i] = bufferpoolGetLargeBuffer(pool);
    }
    for (uint32_t i = 0; i < count; ++i)
    {
        bufferpoolReuseBuffer(pool, buffers[i]);
    }
}

static sbuf_t *makeWriteBuffer(buffer_pool_t *pool, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(pool);
    memorySet(sbufGetMutablePtr(buf), 'w', length);
    sbufSetLength(buf, length);
    return buf;
}

typedef struct cross_loop_write_probe_s
{
    wio_t  *target;
    sbuf_t *buf;
    int     result;
    int     write_callbacks;
    int     close_callbacks;
} cross_loop_write_probe_t;

static void crossLoopWriteCallback(wio_t *io)
{
    cross_loop_write_probe_t *probe = weventGetUserdata(io);
    require(wloopCurrentThreadInNormalCallback(io->loop), "write callback lacks target-loop authority");
    probe->write_callbacks++;
}

static void crossLoopCloseCallback(wio_t *io)
{
    cross_loop_write_probe_t *probe = weventGetUserdata(io);
    probe->close_callbacks++;
}

static void crossLoopWriteEvent(wevent_t *event)
{
    cross_loop_write_probe_t *probe = weventGetUserdata(event);
    probe->result                   = wioWrite(probe->target, probe->buf);
    probe->buf                      = NULL;
}

static wio_t *createSocketPairIO(wloop_t *loop, int *peer_fd)
{
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "failed to create a stream socket pair");
    wio_t *io = wioGet(loop, sockets[0]);
    require(io != NULL, "failed to create a WIO for the stream socket pair");
    *peer_fd = sockets[1];
    return io;
}

#if defined(OS_LINUX) && defined(EVENT_EPOLL)
static int                            fail_upgrade_fd = -1;
static thread_local int               registering_fd  = -1;
static thread_local request_race_t   *registration_race;
static thread_local bool              fail_next_registration;

int __real_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    if (op == EPOLL_CTL_ADD && fail_next_registration)
    {
        fail_next_registration = false;
        errno                  = ENOSPC;
        return -1;
    }
    if (op == EPOLL_CTL_MOD && fd == fail_upgrade_fd)
    {
        errno = ENOSPC;
        return -1;
    }
    int result = __real_epoll_ctl(epfd, op, fd, event);
    if (registration_race != NULL && op == EPOLL_CTL_ADD && fd == registering_fd)
    {
        require(result == 0, "native watcher registration failed before the injected boundary");
        waitForRequestDuringOperation(registration_race);
    }
    return result;
}

static void registrationWriteReady(wio_t *io)
{
    unsigned int *callbacks = weventGetUserdata(io);
    require((wioGetREvents(io) & WW_WRITE) != 0, "upgraded registration did not receive write readiness");
    ++*callbacks;
    require(wioDel(io, WW_WRITE) == 0, "failed to remove upgraded write interest");
}
static void registrationReadReady(wio_t *io)
{
    unsigned int *callbacks = weventGetUserdata(io);
    char          byte      = 0;
    require(recv(wioGetFD(io), &byte, 1, MSG_DONTWAIT) == 1 && byte == 'r',
            "accepted readiness did not receive the queued byte");
    ++*callbacks;
    require(wioDel(io, WW_READ) == 0, "completed readiness could not remove its interest");
}

static void testRejectedRegistrationPreservesLoopAccounting(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the rejected-registration loop");
    const uint32_t initial_ios     = loop->nios;
    const uint32_t initial_actives = loop->nactives;

    /* Epoll rejects regular files with EPERM. Give WIO its own descriptor so
     * normal FILE cleanup and watcher ownership remain independent. */
    FILE *file = tmpfile();
    require(file != NULL, "failed to create the nonpollable regular file");
    const int file_fd = dup(fileno(file));
    require(file_fd >= 0 && fclose(file) == 0, "failed to prepare the regular-file descriptor");
    wio_t *unsupported = wioGet(loop, file_fd);
    require(unsupported != NULL, "failed to create the regular-file WIO");
    errno = 0;
    require(wioAdd(unsupported, registrationReadReady, WW_READ) < 0 && errno == EPERM,
            "epoll registration rejection was reported as success");
    require(wioGetError(unsupported) == EPERM && ! unsupported->active && unsupported->events == 0,
            "rejected registration published active readiness");
    require(loop->nios == initial_ios && loop->nactives == initial_actives,
            "rejected registration changed event-loop accounting");

    unsigned int callbacks = 0;
    int          peer_fd   = -1;
    wio_t       *accepted  = createSocketPairIO(loop, &peer_fd);
    weventSetUserData(accepted, &callbacks);
    require(wioAdd(accepted, registrationReadReady, WW_READ) == 0,
            "valid readiness registration failed after the rejected descriptor");
    require(accepted->active && accepted->events == WW_READ && loop->nios == initial_ios + 1 &&
                loop->nactives == initial_actives + 1,
            "successful registration did not publish exactly one active watcher");
    wevent_cb read_callback = weventGetCallBack(accepted);
    fail_upgrade_fd         = wioGetFD(accepted);
    require(wioAdd(accepted, registrationWriteReady, WW_RDWR) == -ENOSPC, "failed upgrade reported success");
    require(wioGetEvents(accepted) == WW_READ && weventGetCallBack(accepted) == read_callback &&
                loop->nios == initial_ios + 1,
            "failed upgrade changed the callback, existing interest or active count");
    fail_upgrade_fd = -1;
    require(wioAdd(accepted, registrationWriteReady, WW_RDWR) == 0 && wioGetEvents(accepted) == WW_RDWR,
            "upgrade did not register the missing write interest");
    require(wloopProcessEvents(loop, 1000) >= 0 && callbacks == 1 && wioGetEvents(accepted) == WW_READ,
            "upgrade did not deliver write readiness while retaining read interest");
    require(wioAdd(accepted, registrationReadReady, WW_READ) == 0, "failed to restore read callback");
    callbacks = 0;
    require(write(peer_fd, "r", 1) == 1, "failed to make the accepted descriptor readable");
    require(wloopProcessEvents(loop, 1000) >= 0 && callbacks == 1,
            "valid readiness did not dispatch after a failed registration");
    require(! accepted->active && accepted->events == 0 && ! accepted->pending && loop->nios == initial_ios &&
                loop->nactives == initial_actives,
            "readiness retirement did not restore event-loop accounting");

    wioClose(unsupported);
    wioClose(accepted);
    close(peer_fd);
    wloopDestroy(&loop);
}

static void testAdmittedRegistrationPublishesAfterRequest(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the watcher race loop");
    const uint32_t initial_ios     = loop->nios;
    const uint32_t initial_actives = loop->nactives;
    unsigned int   callbacks       = 0;
    int            peer_fd         = -1;
    wio_t         *io              = createSocketPairIO(loop, &peer_fd);
    weventSetUserData(io, &callbacks);

    request_race_t race = {0};
    requestRaceStart(&race, loop);
    registration_race = &race;
    registering_fd    = wioGetFD(io);
    int result        = wioAdd(io, registrationReadReady, WW_READ);
    registering_fd    = -1;
    registration_race = NULL;
    requestRaceJoin(&race);
    require(result == 0 && io->active && io->events == WW_READ && loop->nios == initial_ios + 1 &&
                loop->nactives == initial_actives + 1,
            "the admitted watcher failed to publish exact interest and accounting");

    require(wioAdd(io, registrationReadReady, WW_READ) == 0,
            "the stop request prematurely rejected an owner operation");
    discard wloopProcessEvents(loop, 0);
    require(wloopIsQuiescing(loop), "the next checkpoint did not close watcher admission");
    require(wioAdd(io, registrationWriteReady, WW_RDWR) < 0 && io->events == WW_READ &&
                weventGetCallBack(io) == (wevent_cb) registrationReadReady && loop->nios == initial_ios + 1 &&
                loop->nactives == initial_actives + 1,
            "a close-first watcher upgrade changed interest, callback or loop accounting");
    require(write(peer_fd, "r", 1) == 1, "failed to signal the admitted watcher");
    discard wloopProcessEvents(loop, 0);
    wloopQuiesceNormalWork(loop);
    require(callbacks == 0 && ! io->pending, "quiescence dispatched or retained normal readiness");

    require(wioClose(io) == 0 && loop->nios == initial_ios && loop->nactives == initial_actives,
            "watcher owner cleanup did not restore accounting");
    close(peer_fd);
    wloopDestroy(&loop);
}
#endif

static void requestStopThenWriteEvent(wevent_t *event)
{
    require(wloopCloseNormalAdmission(event->loop), "failed to close admission inside an admitted callback");
    crossLoopWriteEvent(event);
}

static void testDirectWriteCallbackAdmission(env_t *env)
{
    for (unsigned int mode = 0; mode < 4; ++mode)
    {
        const bool datagram = (mode & 1U) != 0;
        const bool nested   = mode >= 2;
        wloop_t   *loop     = wloopCreate(0, env->buffer_pool, 0);
        require(loop != NULL, "failed to create direct-write admission loop");
        int    peer_fd = -1;
        wio_t *target;
        if (datagram)
        {
            sockaddr_u peer;
            memoryZero(&peer, sizeof(peer));
            require(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 0) == 0, "failed to create datagram address");
            peer_fd = socket(AF_INET, SOCK_DGRAM, 0);
            require(peer_fd >= 0 && bind(peer_fd, &peer.sa, sockaddrLen(&peer)) == 0,
                    "failed to bind direct-write datagram peer");
            socklen_t size = sizeof(peer);
            require(getsockname(peer_fd, &peer.sa, &size) == 0, "failed to get datagram peer address");
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            require(fd >= 0, "failed to create direct-write datagram socket");
            target = wioGet(loop, fd);
            require(target != NULL, "failed to wrap direct-write datagram socket");
            wioSetPeerAddr(target, &peer.sa, (int) size);
        }
        else
        {
            target = createSocketPairIO(loop, &peer_fd);
        }
        cross_loop_write_probe_t probe = {.target = target};
        weventSetUserData(target, &probe);
        wioSetCallBackWrite(target, crossLoopWriteCallback);
        warmLargeBufferCache(env->buffer_pool, 1);
        const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
        probe.buf                    = makeWriteBuffer(env->buffer_pool, 1);
        if (nested)
        {
            wevent_t event;
            memoryZero(&event, sizeof(event));
            event.cb       = requestStopThenWriteEvent;
            event.userdata = &probe;
            require(wloopPostEvent(loop, &event), "failed to post admitted nested write");
            discard wloopProcessEvents(loop, 0);
        }
        else
        {
            request_before_write_callback = target;
            probe.result                = wioWrite(target, probe.buf);
            probe.buf                   = NULL;
        }
        require(probe.result == 1 && request_before_write_callback == NULL && wloopQuiesceRequested(loop) &&
                    ! wloopIsQuiescing(loop),
                "a stop request closed admission before an owner checkpoint");
        require(probe.write_callbacks == 1, "a stop request suppressed the admitted turn's synchronous write callback");
        require(! wioIsClosed(target) && write_queue_is_empty(&target->write_queue) &&
                    largeBufferCacheCount(env->buffer_pool) == cached_before,
                "callback admission changed completed-send ownership or closed the socket");
        struct pollfd readable = {.fd = peer_fd, .events = POLLIN};
        char          byte     = 0;
        require(poll(&readable, 1, 1000) == 1 && recv(peer_fd, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'w',
                "the admitted send did not reach its peer");
        discard wloopProcessEvents(loop, 0);
        require(wloopIsQuiescing(loop) && wioWrite(target, makeWriteBuffer(env->buffer_pool, 1)) == -1 &&
                    probe.write_callbacks == 1 && largeBufferCacheCount(env->buffer_pool) == cached_before,
                "effective quiescence admitted a write or lost its transferred buffer");
        wioClose(target);
        close(peer_fd);
        wloopDestroy(&loop);
    }
}

static void testCrossLoopCallbackCannotBorrowAdmission(env_t *env)
{
    wloop_t *loop_a = wloopCreate(0, env->buffer_pool, 0);
    wloop_t *loop_b = wloopCreate(0, env->buffer_pool, 0);
    require(loop_a != NULL && loop_b != NULL, "failed to create the cross-loop write fixtures");

    int                      peer_fd = -1;
    wio_t                   *target  = createSocketPairIO(loop_b, &peer_fd);
    cross_loop_write_probe_t probe   = {.target = target};
    weventSetUserData(target, &probe);
    wioSetCallBackWrite(target, crossLoopWriteCallback);
    wioSetCallBackClose(target, crossLoopCloseCallback);

    warmLargeBufferCache(env->buffer_pool, 1);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    probe.buf                    = makeWriteBuffer(env->buffer_pool, 1);

    require(wloopRequestQuiesce(loop_b), "failed to request target-loop quiescence");
    wloopBeginQuiesce(loop_b);
    wevent_t event;
    memoryZero(&event, sizeof(event));
    event.loop = loop_a;
    event.cb   = crossLoopWriteEvent;
    weventSetUserData(&event, &probe);
    require(wloopPostEvent(loop_a, &event), "failed to post the cross-loop write callback");
    discard wloopProcessEvents(loop_a, 0);

    require(probe.result == -1, "a callback on loop A bypassed loop B's closed admission gate");
    require(probe.write_callbacks == 0 && probe.close_callbacks == 0,
            "a rejected cross-loop write invoked a user callback");
    require(write_queue_is_empty(&target->write_queue), "a rejected cross-loop write published queued data");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "a rejected cross-loop write did not recycle its buffer exactly once");

    wioClose(target);
    close(peer_fd);
    wloopDestroy(&loop_a);
    wloopDestroy(&loop_b);
}

typedef struct accepted_cross_loop_probe_s
{
    wloop_t       *loop_a;
    wloop_t       *loop_b;
    wio_t         *target_a;
    wio_t         *target_b;
    buffer_pool_t *pool;
    int            outer_write_result;
    int            nested_a_write_result;
    unsigned int   target_b_callbacks;
    bool           target_b_saw_b;
    bool           target_b_saw_a;
    bool           outer_restored_a;
    bool           outer_retained_b;
} accepted_cross_loop_probe_t;

static void acceptedCrossLoopWriteCallback(wio_t *io)
{
    accepted_cross_loop_probe_t *probe = weventGetUserdata(io);
    probe->target_b_callbacks++;
    probe->target_b_saw_b = wloopCurrentThreadInNormalCallback(probe->loop_b);
    probe->target_b_saw_a = wloopCurrentThreadInNormalCallback(probe->loop_a);

    require(wloopCloseNormalAdmission(probe->loop_a), "failed to close loop A from loop B's callback");
    probe->nested_a_write_result = wioWrite(probe->target_a, makeWriteBuffer(probe->pool, 1));
}

static void acceptedCrossLoopOuterEvent(wevent_t *event)
{
    accepted_cross_loop_probe_t *probe = weventGetUserdata(event);
    probe->outer_write_result          = wioWrite(probe->target_b, makeWriteBuffer(probe->pool, 1));
    probe->outer_restored_a            = wloopCurrentThreadInNormalCallback(probe->loop_a);
    probe->outer_retained_b            = wloopCurrentThreadInNormalCallback(probe->loop_b);
}

static void testAcceptedCrossLoopWriteBindsTargetAuthority(env_t *env)
{
    wloop_t *loop_a = wloopCreate(0, env->buffer_pool, 0);
    wloop_t *loop_b = wloopCreate(0, env->buffer_pool, 0);
    require(loop_a != NULL && loop_b != NULL, "failed to create accepted cross-loop fixtures");

    int    peer_a   = -1;
    int    peer_b   = -1;
    wio_t *target_a = createSocketPairIO(loop_a, &peer_a);
    wio_t *target_b = createSocketPairIO(loop_b, &peer_b);

    accepted_cross_loop_probe_t probe = {
        .loop_a = loop_a, .loop_b = loop_b, .target_a = target_a, .target_b = target_b, .pool = env->buffer_pool};
    weventSetUserData(target_b, &probe);
    wioSetCallBackWrite(target_b, acceptedCrossLoopWriteCallback);

    wevent_t event;
    memoryZero(&event, sizeof(event));
    event.cb       = acceptedCrossLoopOuterEvent;
    event.userdata = &probe;
    require(wloopPostEvent(loop_a, &event), "failed to post the accepted cross-loop event");
    discard wloopProcessEvents(loop_a, 0);

    require(probe.outer_write_result == 1 && probe.target_b_callbacks == 1,
            "accepted cross-loop write did not complete its synchronous callback once");
    require(probe.target_b_saw_b && ! probe.target_b_saw_a,
            "loop B's synchronous write callback inherited loop A authority");
    require(probe.nested_a_write_result == 1 && wloopQuiesceRequested(loop_a) && ! wloopIsQuiescing(loop_a),
            "loop A stopped admitting synchronous work before its next checkpoint");
    require(probe.outer_restored_a && ! probe.outer_retained_b,
            "returning from loop B's callback did not restore loop A authority");

    wioClose(target_a);
    wioClose(target_b);
    close(peer_a);
    close(peer_b);
    wloopDestroy(&loop_a);
    wloopDestroy(&loop_b);
}

typedef struct event_authority_probe_s
{
    wloop_t *loop_a;
    wloop_t *loop_b;
    bool     saw_a;
    bool     saw_b;
    bool     metadata_is_a;
} event_authority_probe_t;

static void recordEventAuthority(wevent_t *event)
{
    event_authority_probe_t *probe = weventGetUserdata(event);
    probe->saw_a                   = wloopCurrentThreadInNormalCallback(probe->loop_a);
    probe->saw_b                   = wloopCurrentThreadInNormalCallback(probe->loop_b);
    probe->metadata_is_a           = event->loop == probe->loop_a;
}

static void testCustomEventAuthorityUsesDestinationLoop(env_t *env)
{
    wloop_t *loop_a = wloopCreate(0, env->buffer_pool, 0);
    wloop_t *loop_b = wloopCreate(0, env->buffer_pool, 0);
    require(loop_a != NULL && loop_b != NULL, "failed to create custom-event authority fixtures");

    event_authority_probe_t probe = {.loop_a = loop_a, .loop_b = loop_b};
    wevent_t                event;
    memoryZero(&event, sizeof(event));
    event.loop     = loop_b;
    event.cb       = recordEventAuthority;
    event.userdata = &probe;
    require(wloopPostEvent(loop_a, &event), "failed to post the stale-metadata custom event");
    require(event.loop == loop_b, "posting a custom event mutated caller storage");
    discard wloopProcessEvents(loop_a, 0);

    require(probe.saw_a && ! probe.saw_b && probe.metadata_is_a,
            "custom-event authority did not derive from its destination loop");

    wloopDestroy(&loop_a);
    wloopDestroy(&loop_b);
}

typedef struct control_authority_probe_s
{
    wloop_t       *loop;
    wio_t         *target;
    buffer_pool_t *pool;
    bool           saw_normal_authority;
    bool           metadata_matches;
    int            write_result;
    unsigned int   write_callbacks;
} control_authority_probe_t;

static void controlWriteCallback(wio_t *io)
{
    control_authority_probe_t *probe = weventGetUserdata(io);
    require(wloopCurrentThreadInNormalCallback(probe->loop),
            "control-initiated write lacked normal callback authority");
    probe->write_callbacks++;
}

static void controlAuthorityCallback(wevent_t *event)
{
    control_authority_probe_t *probe = weventGetUserdata(event);
    probe->saw_normal_authority      = wloopCurrentThreadInNormalCallback(probe->loop);
    probe->metadata_matches          = event->loop == probe->loop;
    require(wloopCloseNormalAdmission(probe->loop), "failed to request shutdown from control cleanup");
    probe->write_result = wioWrite(probe->target, makeWriteBuffer(probe->pool, 1));
    require(! wloopCurrentThreadInNormalCallback(probe->loop), "write leaked normal authority into control cleanup");
}

static void testWakeControlCallbackClearsNormalAuthority(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create the control-authority loop");
    int    peer_fd = -1;
    wio_t *target  = createSocketPairIO(loop, &peer_fd);

    control_authority_probe_t probe = {.loop = loop, .target = target, .pool = env->buffer_pool};
    weventSetUserData(target, &probe);
    wioSetCallBackWrite(target, controlWriteCallback);

    wevent_t event;
    memoryZero(&event, sizeof(event));
    event.loop     = NULL;
    event.cb       = controlAuthorityCallback;
    event.userdata = &probe;
    require(wloopPostControlEvent(loop, &event), "failed to post the control-authority callback");
    discard wloopProcessEvents(loop, 0);

    require(! probe.saw_normal_authority && probe.metadata_matches,
            "control cleanup inherited the surrounding wake callback's normal authority");
    require(probe.write_result == 1 && probe.write_callbacks == 1 && ! wloopIsQuiescing(loop),
            "a request during the admitted turn suppressed an independent control-initiated write");

    discard wloopProcessEvents(loop, 0);
    require(wloopIsQuiescing(loop) && wloopPostControlEvent(loop, &event),
            "effective quiescence did not retain the cleanup control lane");
    wloopQuiesceNormalWork(loop);
    require(! probe.saw_normal_authority && probe.write_result == -1 && probe.write_callbacks == 1,
            "control cleanup restarted normal work after effective quiescence");

    wioClose(target);
    close(peer_fd);
    wloopDestroy(&loop);
}

static void testHighLevelWriteRefusalReturnsBufferAndKeepsCallerFD(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the high-level write refusal loop");
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0,
            "failed to create the unregistered high-level write descriptors");
    wloopBeginQuiesce(loop);
    const uint32_t initial_ios     = loop->nios;
    const uint32_t initial_actives = loop->nactives;
    warmLargeBufferCache(env->buffer_pool, 1);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);

    require(wWrite(loop, sockets[0], makeWriteBuffer(env->buffer_pool, 1), NULL) == NULL,
            "high-level write created a WIO after effective quiescence");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "high-level write registration refusal did not return the transferred buffer exactly once");
    require(((size_t) sockets[0] >= loop->ios.maxsize || loop->ios.ptr[sockets[0]] == NULL) &&
                loop->nios == initial_ios && loop->nactives == initial_actives,
            "high-level write refusal published WIO ownership or changed watcher accounting");
    char byte;
    errno = 0;
    require(recv(sockets[1], &byte, sizeof(byte), MSG_DONTWAIT) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK),
            "high-level write registration refusal sent bytes or closed the caller descriptor");

    wloopDestroy(&loop);
    require(fcntl(sockets[0], F_GETFD) >= 0 && fcntl(sockets[1], F_GETFD) >= 0,
            "loop cleanup closed a descriptor whose registration was refused");
    require(close(sockets[0]) == 0 && close(sockets[1]) == 0,
            "caller could not retire its unregistered high-level write descriptors");
}

static int force_queue_fd = -1;

static void testClosedAdmissionRejectsExistingQueueWrite(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create the queued-write loop");
    int    peer_fd = -1;
    wio_t *io      = createSocketPairIO(loop, &peer_fd);

    warmLargeBufferCache(env->buffer_pool, 2);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    sbuf_t        *queued        = makeWriteBuffer(env->buffer_pool, 1);
    force_queue_fd               = wioGetFD(io);
    require(wioWrite(io, queued) == 0, "could not queue initial write");
    force_queue_fd = -1;

    require(wloopRequestQuiesce(loop), "failed to request queued-write quiescence");
    wloopBeginQuiesce(loop);
    require(wioWrite(io, makeWriteBuffer(env->buffer_pool, 1)) == -1,
            "a write joined an existing queue after admission closed");
    require(write_queue_front(&io->write_queue)->buf == queued && wioGetWriteBufSize(io) == 1,
            "a rejected write mutated the existing stream queue");
    require(largeBufferCacheCount(env->buffer_pool) == cached_before - 1U,
            "a rejected queued write leaked or duplicated its transferred buffer");

    wioClose(io);
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "queued-write cleanup did not settle the pre-existing buffer once");

    close(peer_fd);
    wloopDestroy(&loop);
}

static thread_local request_race_t   *partial_write_race;
static thread_local int               partial_write_fd = -1;

ssize_t __real_send(int socket, const void *buffer, size_t length, int flags);
ssize_t __wrap_send(int socket, const void *buffer, size_t length, int flags);

ssize_t __wrap_send(int socket, const void *buffer, size_t length, int flags)
{
    if (socket == force_queue_fd)
    {
        errno = EAGAIN;
        return -1;
    }
    if (partial_write_race == NULL || socket != partial_write_fd)
    {
        return __real_send(socket, buffer, length, flags);
    }
    require(length > 1, "the partial-send fixture received an undersized write");
    ssize_t result = __real_send(socket, buffer, 1, flags);
    require(result == 1, "the partial-send fixture did not send one byte");
    waitForRequestDuringOperation(partial_write_race);
    return result;
}

static void testAdmittedPartialWritePublishesAfterRequest(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the partial-write loop");
    const uint32_t           initial_ios = loop->nios;
    int    peer_fd = -1;
    wio_t *io      = createSocketPairIO(loop, &peer_fd);
    cross_loop_write_probe_t probe       = {.target = io};
    weventSetUserData(io, &probe);
    wioSetCallBackWrite(io, crossLoopWriteCallback);

    warmLargeBufferCache(env->buffer_pool, 1);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
    request_race_t race          = {0};
    requestRaceStart(&race, loop);
    partial_write_race = &race;
    partial_write_fd   = wioGetFD(io);
    int result         = wioWrite(io, makeWriteBuffer(env->buffer_pool, 4));
    partial_write_fd   = -1;
    partial_write_race = NULL;
    requestRaceJoin(&race);

    require(result == 1 && probe.write_callbacks == 1 && ! wioIsClosed(io),
            "the requested stop interrupted an admitted partial send or its callback");
    require(write_queue_size(&io->write_queue) == 1 && wioGetWriteBufSize(io) == 3 && io->active &&
                io->events == WW_WRITE && loop->nios == initial_ios + 1,
            "the partial send failed to publish its exact queue or watcher accounting");
    const sbuf_t *remainder = write_queue_front(&io->write_queue)->buf;
    require(sbufGetLength(remainder) == 3 && memcmp(sbufGetRawPtr(remainder), "www", 3) == 0 &&
                largeBufferCacheCount(env->buffer_pool) == cached_before - 1U,
            "the admitted partial write changed or prematurely recycled the queued remainder");
    char byte = 0;
    require(recv(peer_fd, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'w' && recv(peer_fd, &byte, 1, MSG_DONTWAIT) == -1 &&
                errno == EAGAIN,
            "the native write sent a different byte count than it reported");

    wioClose(io);
    require(largeBufferCacheCount(env->buffer_pool) == cached_before && loop->nios == initial_ios,
            "partial-write cleanup did not reclaim the queued remainder and watcher exactly once");

    close(peer_fd);
    wloopDestroy(&loop);
}

typedef struct replenishing_write_probe_s
{
    buffer_pool_t *pool;
    unsigned int   callbacks;
} replenishing_write_probe_t;

static void replenishWriteQueue(wio_t *io)
{
    replenishing_write_probe_t *probe = weventGetUserdata(io);
    require(++probe->callbacks <= 2, "write callbacks extended the captured drain beyond its entry count");
    if (probe->callbacks == 1)
    {
        require(wloopRequestQuiesce(io->loop), "replenishing write could not request quiescence");
    }
    require(! wloopIsQuiescing(io->loop) && wioWrite(io, makeWriteBuffer(probe->pool, 1)) == 0,
            "the final write turn could not append deferred output");
}

static void testReplenishingWriteReturnsToCheckpoint(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare replenishing-write loop");
    int                        peer_fd = -1;
    wio_t                     *io      = createSocketPairIO(loop, &peer_fd);
    replenishing_write_probe_t probe   = {.pool = env->buffer_pool};
    weventSetUserData(io, &probe);
    wioSetCallBackWrite(io, replenishWriteQueue);
    warmLargeBufferCache(env->buffer_pool, 4);
    const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);

    force_queue_fd = wioGetFD(io);
    require(wioWrite(io, makeWriteBuffer(env->buffer_pool, 1)) == 0 &&
                wioWrite(io, makeWriteBuffer(env->buffer_pool, 1)) == 0,
            "failed to queue the two initial write records");
    force_queue_fd = -1;
    require(write_queue_size(&io->write_queue) == 2 && probe.callbacks == 0,
            "initial writes bypassed the queue fixture");

    require(wloopProcessEvents(loop, 0) >= 0 && probe.callbacks == 2 && write_queue_size(&io->write_queue) == 2 &&
                wioGetWriteBufSize(io) == 2 && wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop),
            "the final write turn did not finish its snapshot and retain replenished output");
    char received[4] = {0};
    require(recv(peer_fd, received, sizeof(received), MSG_DONTWAIT) == 2 && memoryEqual(received, "ww", 2),
            "the write drain sent output beyond its captured records");
    require(wloopProcessEvents(loop, 0) == 0 && wloopIsQuiescing(loop) && probe.callbacks == 2,
            "replenished output prevented the next checkpoint from quiescing");
    wloopQuiesceNormalWork(loop);
    wioClose(io);
    require(largeBufferCacheCount(env->buffer_pool) == cached_before,
            "quiescence leaked or duplicated a replenished write buffer");

    close(peer_fd);
    wloopDestroy(&loop);
}

static thread_local request_race_t *timer_race;
static thread_local request_race_t *idle_race;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
void              *__real_eventloopZalloc(size_t size);
void              *__wrap_eventloopZalloc(size_t size);

unsigned long long __wrap_getHRTimeUs(void)
{
    if (timer_race != NULL)
    {
        waitForRequestDuringOperation(timer_race);
    }
    return __real_getHRTimeUs();
}

void *__wrap_eventloopZalloc(size_t size)
{
    if (idle_race != NULL && size == sizeof(widle_t))
    {
        waitForRequestDuringOperation(idle_race);
    }
    return __real_eventloopZalloc(size);
}

static void unexpectedTimerCallback(wtimer_t *timer)
{
    discard timer;
    require(false, "dispatched an ordinary timer callback after closure");
}

static void testAdmittedTimerPublishesAfterRequest(env_t *env, bool reset)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the timer race loop");
    const uint32_t initial_actives = loop->nactives;
    wtimer_t      *timer           = reset ? wtimerAddDeadline(loop, unexpectedTimerCallback, 700) : NULL;
    require(! reset || timer != NULL, "failed to install the timer to be reset");

    request_race_t race = {0};
    requestRaceStart(&race, loop);
    timer_race        = &race;
    bool reset_result = false;
    if (reset)
    {
        reset_result = wtimerReset(timer, 1);
    }
    else
    {
        timer = wtimerAddDeadline(loop, unexpectedTimerCallback, 1);
    }
    timer_race = NULL;
    requestRaceJoin(&race);
    require((! reset || reset_result) && timer != NULL && timer->active && timer->loop == loop &&
                loop->timers.root == &timer->node && loop->ntimers == 1 && loop->nactives == initial_actives + 1,
            "an admitted timer installation or reset did not publish its live handle");
    require(timer->next_timeout == loop->cur_hrtime + 1000 && wtimerReset(timer, 500),
            "a requested stop prematurely refused a timer reset");
    wtimer_t *following = wtimerAddDeadline(loop, unexpectedTimerCallback, 1);
    require(following != NULL && loop->ntimers == 2 && loop->nactives == initial_actives + 2,
            "a requested stop prematurely refused a later timer installation");
    const uint64_t deadline = timer->next_timeout;

    discard wloopProcessEvents(loop, 0);
    require(wloopIsQuiescing(loop) && ! wtimerReset(timer, 700) && timer->next_timeout == deadline &&
                wtimerAdd(loop, unexpectedTimerCallback, 1, 1) == NULL &&
                wtimerAddPeriod(loop, unexpectedTimerCallback, 0, -1, -1, -1, -1, 1) == NULL &&
                loop->realtimers.root == NULL && loop->ntimers == 2,
            "effective quiescence changed existing timers or admitted a new timer operation");
    wloopQuiesceNormalWork(loop);
    require(timer->quiesced && ! timer->active && ! timer->pending && loop->timers.root == NULL && loop->ntimers == 0 &&
                loop->nactives == initial_actives,
            "quiescence failed to detach the admitted timer while retaining its owner handle");
    require(following->quiesced && ! following->active && ! following->pending,
            "the timer installed after the request was not retained for owner cleanup");
    wtimerDeleteAndClear(&following);
    wtimerDeleteAndClear(&timer);
    require(timer == NULL && following == NULL && list_empty(&loop->quiesced_timers),
            "owner cleanup did not retire both timers once");
    wloopDestroy(&loop);
}

static void unexpectedIdleCallback(widle_t *idle)
{
    discard idle;
    require(false, "dispatched an ordinary idle callback after closure");
}

static void testAdmittedIdlePublishesAfterRequest(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the idle race loop");
    const uint32_t initial_actives = loop->nactives;

    request_race_t race = {0};
    requestRaceStart(&race, loop);
    idle_race     = &race;
    widle_t *idle = widleAdd(loop, unexpectedIdleCallback, INFINITE);
    idle_race     = NULL;
    requestRaceJoin(&race);
    require(idle != NULL && idle->active && idle->loop == loop && loop->idles.next == &idle->node &&
                loop->nidles == 1 && loop->nactives == initial_actives + 1,
            "the admitted idle failed to publish a live handle and accounting");
    require(widleAdd(loop, unexpectedIdleCallback, 1) != NULL && loop->nidles == 2,
            "a stop request prematurely refused another idle installation");
    discard wloopProcessEvents(loop, 0);
    require(wloopIsQuiescing(loop) && widleAdd(loop, unexpectedIdleCallback, 1) == NULL && loop->nidles == 2,
            "effective quiescence admitted an idle or changed its inventory");
    wloopQuiesceNormalWork(loop);
    require(list_empty(&loop->idles) && loop->nidles == 0 && loop->nactives == initial_actives,
            "quiescence failed to retire the admitted idle");
    wloopDestroy(&loop);
}

typedef struct connect_race_s
{
    request_race_t   admission;
    int              fd;
    int              native_result;
    int              close_error;
    unsigned int     close_callbacks;
} connect_race_t;

static thread_local connect_race_t *connect_race;
#if HAVE_EVENTFD
static thread_local int refused_native_connect_fd = -1;
#endif

int __real_connect(int socket, const struct sockaddr *address, socklen_t address_length);
int __wrap_connect(int socket, const struct sockaddr *address, socklen_t address_length);

int __wrap_connect(int socket, const struct sockaddr *address, socklen_t address_length)
{
#if HAVE_EVENTFD
    if (socket == refused_native_connect_fd)
    {
        refused_native_connect_fd = -1;
        errno                     = ECONNREFUSED;
        return -1;
    }
#endif
    int result = __real_connect(socket, address, address_length);
    if (connect_race != NULL && connect_race->fd == socket)
    {
        int error = errno;
        require(result == 0 || (result == -1 && error == EINPROGRESS), "native loopback connect was not admitted");
        connect_race->native_result = result;
        waitForRequestDuringOperation(&connect_race->admission);
        errno = error;
    }
    return result;
}

static void unexpectedConnectCallback(wio_t *io)
{
    discard io;
    require(false, "ran a refused connect callback");
}

static void connectRaceCloseCallback(wio_t *io)
{
    connect_race_t *race = weventGetUserdata(io);
    require(wioIsClosed(io) && wioGetFD(io) == race->fd && ! io->active && io->events == 0 && ! io->pending &&
                io->connect_timer == NULL && ! wloopCurrentThreadInNormalCallback(io->loop),
            "connect close did not retire the watcher and timer under control authority");
    race->close_error = wioGetError(io);
    ++race->close_callbacks;
}

static void testAdmittedNativeConnectSettlesAfterRequest(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare the connect race loop");
    const uint32_t initial_ios     = loop->nios;
    const uint32_t initial_actives = loop->nactives;

    sockaddr_u address;
    require(sockaddrSetIpAddressPort(&address, "127.0.0.1", 0) == 0, "failed to create the loopback address");
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    require(listener >= 0 && bind(listener, &address.sa, sockaddrLen(&address)) == 0 && listen(listener, 1) == 0,
            "failed to create the connect race listener");
    socklen_t address_length = sizeof(address);
    require(getsockname(listener, &address.sa, &address_length) == 0, "failed to get the connect race address");

    connect_race_t race = {.fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), .native_result = -2};
    require(race.fd >= 0, "failed to create the connect race socket");
    wio_t *io = wioGet(loop, race.fd);
    require(io != NULL, "failed to create the connect race WIO");
    wioSetPeerAddr(io, &address.sa, (int) address_length);
    wioSetCallBackConnect(io, unexpectedConnectCallback);
    wioSetCallBackClose(io, connectRaceCloseCallback);
    weventSetUserData(io, &race);

    requestRaceStart(&race.admission, loop);
    connect_race = &race;
    int result   = wioConnect(io);
    connect_race = NULL;
    requestRaceJoin(&race.admission);
    require(race.native_result >= -1 && result == 0 && ! wioIsClosed(io) && race.close_callbacks == 0,
            "a stop request interrupted the admitted native connect and its follow-up publication");
    discard wloopProcessEvents(loop, 0);
    require(wloopIsQuiescing(loop), "the next checkpoint did not enter connect quiescence");
    wloopQuiesceNormalWork(loop);
    require(wioClose(io) == 0, "owner cleanup failed to close the admitted native connect");
    require(! wioExists(loop, race.fd) && race.close_callbacks == 1 && loop->custom_events.size == 0 &&
                loop->nios == initial_ios && loop->nactives == initial_actives,
            "owner cleanup failed to settle the admitted native connect exactly once");
    require(fcntl(race.fd, F_GETFD) == -1 && errno == EBADF, "connect cleanup retained its native descriptor");
    close(listener);
    wloopDestroy(&loop);
}

/*
 * A loop blocked in the poller with no pending work must leave promptly when
 * another thread requests a stop. "Promptly" here means without depending on a
 * polling interval: the request writes to the loop's wakeup descriptor.
 */
static void testStopWakesBlockedLoop(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    runnerStart(&runner);
    require(waitForFlag(&runner.running, 2000), "the loop thread did not start");

    // Give the loop time to reach its blocking poll before requesting the stop.
    wwSleepMS(50);

    require(! wloopQuiesceRequested(runner.loop), "the loop reported a stop request before one was made");
    require(wloopRequestQuiesce(runner.loop), "wloopRequestQuiesce() failed to wake a blocked loop");
    require(wloopQuiesceRequested(runner.loop), "wloopRequestQuiesce() did not publish the stop request");

    require(waitForFlag(&runner.finished, 2000), "a blocked loop did not stop after a stop request");
    runnerJoin(&runner);

    require(runner.result == kWLoopRunQuiesced, "the stopped loop reported a run error");
    runnerDestroy(&runner);
}

/*
 * Worker 0 may request a stop before the target worker reached wloopRun(); the
 * flag has to survive that ordering instead of being consumed by a wakeup that
 * nobody was waiting for.
 */
static void testStopBeforeRunIsHonored(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    require(wloopRequestQuiesce(runner.loop), "wloopRequestQuiesce() failed before the loop started");
    for (size_t i = 1; i < LARGE_STOP_REQUEST_SET; ++i)
    {
        require(wloopRequestQuiesce(runner.loop), "a coalesced pre-start stop request failed");
    }

    runnerStart(&runner);

    require(waitForFlag(&runner.finished, 2000), "a loop started after a stop request kept running");
    runnerJoin(&runner);

    for (size_t i = 0; i < LARGE_STOP_REQUEST_SET; ++i)
    {
        require(wloopRequestQuiesce(runner.loop), "a coalesced post-exit stop request failed");
    }

    runnerDestroy(&runner);
}

/* Repeated requests must coalesce rather than corrupt the loop state. */
static void testRepeatedStopRequests(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    runnerStart(&runner);
    require(waitForFlag(&runner.running, 2000), "the loop thread did not start");
    wwSleepMS(50);

    for (size_t i = 0; i < LARGE_STOP_REQUEST_SET; ++i)
    {
        require(wloopRequestQuiesce(runner.loop), "a repeated wloopRequestQuiesce() failed");
    }

    require(waitForFlag(&runner.finished, 2000), "the loop did not stop after repeated stop requests");
    runnerJoin(&runner);

    // Requesting a stop on an already stopped (but not yet destroyed) loop stays
    // safe; this is the shutdown ordering where a worker exits on its own just
    // as worker 0 asks it to stop.
    require(wloopRequestQuiesce(runner.loop), "wloopRequestQuiesce() failed on an already stopped loop");

    runnerDestroy(&runner);
}

typedef struct stop_requester_s
{
    wloop_t  *loop;
    wthread_t thread;
} stop_requester_t;

static WTHREAD_ROUTINE(stopRequesterMain) // NOLINT
{
    stop_requester_t *requester = userdata;

    testWorkerBindWID(0);
    for (size_t i = 0; i < STOPS_PER_THREAD; ++i)
    {
        require(wloopRequestQuiesce(requester->loop), "a concurrent repeated stop request failed");
    }
    return 0;
}

static void testConcurrentRepeatedStopRequests(env_t *env)
{
    loop_runner_t    runner;
    stop_requester_t requesters[STOP_REQUEST_THREADS];
    runnerCreate(&runner, env);
    runnerStart(&runner);
    require(waitForFlag(&runner.running, 2000), "the loop thread did not start");
    wwSleepMS(50);

    for (size_t i = 0; i < STOP_REQUEST_THREADS; ++i)
    {
        requesters[i].loop = runner.loop;
        require(threadCreate(&requesters[i].thread, stopRequesterMain, &requesters[i]) == kWThreadErrorNone,
                "failed to spawn a stop-request thread");
    }
    for (size_t i = 0; i < STOP_REQUEST_THREADS; ++i)
    {
        threadJoin(requesters[i].thread);
    }

    require(waitForFlag(&runner.finished, 2000), "the loop did not stop after concurrent repeated requests");
    runnerJoin(&runner);
    runnerDestroy(&runner);
}

static void testStopCoveredByExistingEventWake(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    wevent_t event;
    memoryZero(&event, sizeof(event));
    require(wloopPostEvent(runner.loop, &event), "failed to queue the event that arms the shared wake");
    require(runner.loop->wakeup_pending, "custom event did not arm the shared wake");
    require(wloopRequestQuiesce(runner.loop), "existing custom-event wake did not cover the stop request");

    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "stop covered by an existing event wake was not honored");
    runnerJoin(&runner);
    runnerDestroy(&runner);
}

typedef struct timer_quiesce_probe_s
{
    loop_runner_t runner;
    wtimer_t     *victim;
    atomic_bool   stop_ran;
    atomic_bool   victim_ran;
} timer_quiesce_probe_t;

static void victimTimerCallback(wtimer_t *timer)
{
    timer_quiesce_probe_t *probe = weventGetUserdata(timer);
    atomicStoreExplicit(&probe->victim_ran, true, memory_order_release);
}

static void stopTimerCallback(wtimer_t *timer)
{
    timer_quiesce_probe_t *probe = weventGetUserdata(timer);
    atomicStoreExplicit(&probe->stop_ran, true, memory_order_release);
    require(wloopRequestQuiesce(probe->runner.loop), "timer callback could not request quiescence");
}

static WTHREAD_ROUTINE(timerQuiesceRunnerMain) // NOLINT
{
    timer_quiesce_probe_t *probe = userdata;

    testWorkerBindWID(0);
    probe->runner.result = wloopRun(probe->runner.loop);
    wloopQuiesceNormalWork(probe->runner.loop);
    wtimerDelete(probe->victim);
    probe->victim = NULL;
    return 0;
}

static void testFinalTurnTimerRemainsDeletable(env_t *env)
{
    timer_quiesce_probe_t probe;
    memoryZero(&probe, sizeof(probe));
    runnerCreate(&probe.runner, env);

    probe.victim         = wtimerAdd(probe.runner.loop, victimTimerCallback, 1, INFINITE);
    wtimer_t *stop_timer = wtimerAdd(probe.runner.loop, stopTimerCallback, 1, 1);
    require(probe.victim != NULL && stop_timer != NULL, "failed to create timer quiesce fixtures");
    weventSetUserData(probe.victim, &probe);
    weventSetUserData(stop_timer, &probe);
    weventSetPriority(stop_timer, WEVENT_HIGH_PRIORITY);
    heap_remove(&probe.runner.loop->timers, &probe.victim->node);
    probe.victim->next_timeout = 0;
    heap_insert(&probe.runner.loop->timers, &probe.victim->node);
    heap_remove(&probe.runner.loop->timers, &stop_timer->node);
    stop_timer->next_timeout = 0;
    heap_insert(&probe.runner.loop->timers, &stop_timer->node);

    require(threadCreate(&probe.runner.thread, timerQuiesceRunnerMain, &probe) == kWThreadErrorNone,
            "failed to spawn timer quiesce runner");
    runnerJoin(&probe.runner);

    require(probe.runner.result == kWLoopRunQuiesced, "timer quiesce did not stop the loop normally");
    require(atomicLoadExplicit(&probe.stop_ran, memory_order_acquire), "the quiesce timer did not run");
    require(atomicLoadExplicit(&probe.victim_ran, memory_order_acquire),
            "a requested stop interrupted the admitted pending-timer batch");
    require(probe.victim == NULL, "the completed-turn timer was not deletable during drain");
    runnerDestroy(&probe.runner);
}

typedef struct readiness_batch_probe_s
{
    loop_runner_t runner;
    wio_t        *stop_io;
    wio_t        *victim_io;
    int           stop_peer;
    int           victim_peer;
    atomic_bool   stop_ran;
    atomic_bool   victim_ran;
} readiness_batch_probe_t;

static void readinessBatchVictimRead(wio_t *io, sbuf_t *buf)
{
    readiness_batch_probe_t *probe = weventGetUserdata(io);
    atomicStoreExplicit(&probe->victim_ran, true, memory_order_release);
    bufferpoolReuseBuffer(probe->runner.pool, buf);
}

static void readinessBatchStopRead(wio_t *io, sbuf_t *buf)
{
    readiness_batch_probe_t *probe = weventGetUserdata(io);
    bufferpoolReuseBuffer(probe->runner.pool, buf);
    atomicStoreExplicit(&probe->stop_ran, true, memory_order_release);
    require(wloopRequestQuiesce(probe->runner.loop), "readiness callback could not request quiescence");
}

static void testReadinessBatchCompletesBeforeQuiescence(env_t *env)
{
    readiness_batch_probe_t probe;
    int                     stop_pair[2];
    int                     victim_pair[2];

    memoryZero(&probe, sizeof(probe));
    runnerCreate(&probe.runner, env);
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, stop_pair) == 0, "failed to create stop readiness pair");
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, victim_pair) == 0, "failed to create victim readiness pair");

    probe.stop_peer   = stop_pair[1];
    probe.victim_peer = victim_pair[1];
    probe.stop_io     = wioGet(probe.runner.loop, stop_pair[0]);
    probe.victim_io   = wioGet(probe.runner.loop, victim_pair[0]);
    require(probe.stop_io != NULL && probe.victim_io != NULL, "failed to create readiness io fixtures");

    weventSetUserData(probe.stop_io, &probe);
    weventSetUserData(probe.victim_io, &probe);
    weventSetPriority(probe.stop_io, WEVENT_HIGH_PRIORITY);
    weventSetPriority(probe.victim_io, WEVENT_NORMAL_PRIORITY);
    wioSetCallBackRead(probe.stop_io, readinessBatchStopRead);
    wioSetCallBackRead(probe.victim_io, readinessBatchVictimRead);
    require(wioRead(probe.stop_io) == 0 && wioRead(probe.victim_io) == 0, "failed to register readiness fixtures");
    require(send(probe.stop_peer, "s", 1, 0) == 1 && send(probe.victim_peer, "v", 1, 0) == 1,
            "failed to make both readiness fixtures ready");

    runnerStart(&probe.runner);
    require(waitForFlag(&probe.runner.finished, 2000), "readiness batch did not stop the loop");
    runnerJoin(&probe.runner);

    require(probe.runner.result == kWLoopRunQuiesced, "readiness quiesce did not stop the loop normally");
    require(atomicLoadExplicit(&probe.stop_ran, memory_order_acquire), "the first readiness callback did not run");
    require(atomicLoadExplicit(&probe.victim_ran, memory_order_acquire),
            "a requested stop interrupted the admitted readiness batch");
    require(! probe.victim_io->pending, "completed readiness remained pending");

    closesocket(probe.stop_peer);
    closesocket(probe.victim_peer);
    runnerDestroy(&probe.runner);
}

typedef struct startup_requester_s
{
    wloop_t     *loop;
    atomic_bool  ready;
    atomic_bool *start_gate;
    wthread_t    thread;
    bool         success;
} startup_requester_t;

static WTHREAD_ROUTINE(startupRequesterMain) // NOLINT
{
    startup_requester_t *requester = userdata;

    testWorkerBindWID(0);
    atomicStoreExplicit(&requester->ready, true, memory_order_release);
    while (! atomicLoadExplicit(requester->start_gate, memory_order_acquire))
    {
    }
    requester->success = wloopRequestQuiesce(requester->loop);
    return 0;
}

/*
 * Release wloopRun() and the first stop request from the same gate. This is a
 * functional stress test in normal builds and a regression test for the
 * intern_nevents startup handoff when run under ThreadSanitizer.
 */
static void testFirstStopRacesLoopStartup(env_t *env)
{
    for (int attempt = 0; attempt < 32; ++attempt)
    {
        loop_runner_t       runner;
        startup_requester_t requester;
        runnerCreate(&runner, env);
        runner.wait_for_start_gate = true;
        runnerStart(&runner);
        require(waitForFlag(&runner.running, 2000), "the loop thread did not start");

        memoryZero(&requester, sizeof(requester));
        requester.loop       = runner.loop;
        requester.start_gate = &runner.start_gate;
        require(threadCreate(&requester.thread, startupRequesterMain, &requester) == kWThreadErrorNone,
                "failed to spawn the startup stop-request thread");
        require(waitForFlag(&requester.ready, 2000), "the startup stop-request thread did not start");

        atomicStoreExplicit(&runner.start_gate, true, memory_order_release);
        threadJoin(requester.thread);
        require(requester.success, "the first stop request failed while racing loop startup");
        require(waitForFlag(&runner.finished, 2000), "the loop did not stop after the startup race");
        runnerJoin(&runner);
        runnerDestroy(&runner);
    }
}

/* A stop request racing the loop thread's own exit must be safe both ways. */
static void testStopRacingSelfExit(env_t *env)
{
    for (int attempt = 0; attempt < 32; ++attempt)
    {
        // Each attempt is a new thread, so each attempt gets its own pool.
        loop_runner_t runner;
        runnerCreate(&runner, env);
        runnerStart(&runner);
        require(waitForFlag(&runner.running, 2000), "the loop thread did not start");

        // No settling delay: the request lands anywhere between "not yet in the
        // poller" and "already returning".
        require(wloopRequestQuiesce(runner.loop), "wloopRequestQuiesce() failed while racing the loop thread");

        require(waitForFlag(&runner.finished, 2000), "the loop did not stop while racing its own exit");
        runnerJoin(&runner);
        runnerDestroy(&runner);
    }
}

/* Lifecycle hooks can finish without a loop and have no callback authority. */
static void testNullLoop(void)
{
    wloopEnterOperation();
    wloopLeaveOperation(NULL);
    require(! wloopCurrentThreadInNormalCallback(NULL), "absent loop reported callback authority");
    require(wloopWakeup(NULL) == -1, "wakeup accepted a missing loop");
    require(! wloopRequestQuiesce(NULL), "wloopRequestQuiesce(NULL) did not fail");
    require(! wloopQuiesceRequested(NULL), "wloopQuiesceRequested(NULL) did not report false");
}

static void controlCleanupCallback(wevent_t *event)
{
    unsigned int *runs = weventGetUserdata(event);
    ++*runs;
}

typedef struct custom_event_batch_quiesce_probe_s
{
    wloop_t     *loop;
    unsigned int stopper_runs;
    unsigned int victim_runs;
    unsigned int next_turn_runs;
    wtimer_t    *next_turn_timer;
} custom_event_batch_quiesce_probe_t;

static void customEventNextTurnVictim(wevent_t *event)
{
    custom_event_batch_quiesce_probe_t *probe = weventGetUserdata(event);
    ++probe->next_turn_runs;
}

static void customEventBatchStopper(wevent_t *event)
{
    custom_event_batch_quiesce_probe_t *probe = weventGetUserdata(event);
    ++probe->stopper_runs;
    require(wloopRequestQuiesce(probe->loop), "custom-event batch could not request quiescence");
    require(! wloopIsQuiescing(probe->loop), "a callback request changed the admitted turn's phase");
    probe->next_turn_timer = wtimerAddDeadline(probe->loop, unexpectedTimerCallback, 1);
    require(probe->next_turn_timer != NULL, "the admitted turn could not publish a timer after its stop request");
    wevent_t next = {.cb = customEventNextTurnVictim, .userdata = probe};
    require(wloopPostEvent(probe->loop, &next), "the admitted turn could not queue next-turn work");
}

static void customEventBatchVictim(wevent_t *event)
{
    custom_event_batch_quiesce_probe_t *probe = weventGetUserdata(event);
    ++probe->victim_runs;
}

static void testFinalCustomEventTurnAndNextTurnCancellation(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create the custom-event batch fixture");

    custom_event_batch_quiesce_probe_t probe = {.loop = loop};
    wevent_t                           event;
    memoryZero(&event, sizeof(event));
    event.userdata = &probe;
    event.cb       = customEventBatchStopper;
    require(wloopPostEvent(loop, &event), "failed to post the custom-event batch stopper");
    event.cb = customEventBatchVictim;
    require(wloopPostEvent(loop, &event), "failed to post the custom-event batch victim");

    discard wloopProcessEvents(loop, 0);
    require(probe.stopper_runs == 1, "custom-event batch stopper did not run exactly once");
    require(probe.victim_runs == 1 && probe.next_turn_runs == 0 && ! wloopIsQuiescing(loop),
            "the final admitted turn did not complete exactly its captured event batch");
    discard wloopProcessEvents(loop, 0);
    require(wloopIsQuiescing(loop) && probe.next_turn_runs == 0,
            "the next zero-timeout checkpoint dispatched work after observing the request");
    wloopQuiesceNormalWork(loop);
    require(probe.next_turn_timer->quiesced && ! probe.next_turn_timer->pending && loop->ntimers == 0 &&
                event_queue_empty(&loop->custom_events),
            "quiescence did not settle work published by the final turn");
    wtimerDeleteAndClear(&probe.next_turn_timer);
    require(list_empty(&loop->quiesced_timers), "final-turn timer cleanup retained an owner handle");

    wloopDestroy(&loop);
}

enum
{
    kCustomEventChunkTestRecords = 80,
};

typedef struct custom_event_chunk_order_probe_s
{
    uint32_t controls;
    uint32_t normals;
    bool     failed;
} custom_event_chunk_order_probe_t;

static void customEventChunkControl(wevent_t *event)
{
    custom_event_chunk_order_probe_t *probe = weventGetUserdata(event);
    const uint32_t                    index = (uint32_t) (uintptr_t) event->privdata;
    if (index != probe->controls || probe->normals != 0)
    {
        probe->failed = true;
    }
    ++probe->controls;
}

static void customEventChunkNormal(wevent_t *event)
{
    custom_event_chunk_order_probe_t *probe = weventGetUserdata(event);
    const uint32_t                    index = (uint32_t) (uintptr_t) event->privdata;
    if (index != probe->normals || probe->controls != kCustomEventChunkTestRecords)
    {
        probe->failed = true;
    }
    ++probe->normals;
}

static void testChunkedCustomEventsKeepControlFirstAndFIFO(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create chunked custom-event ordering fixture");

    custom_event_chunk_order_probe_t probe;
    memoryZero(&probe, sizeof(probe));
    for (uint32_t index = 0; index < kCustomEventChunkTestRecords; ++index)
    {
        wevent_t event;
        memoryZero(&event, sizeof(event));
        event.cb       = customEventChunkNormal;
        event.userdata = &probe;
        event.privdata = (void *) (uintptr_t) index;
        require(wloopPostEvent(loop, &event), "failed to post chunked normal event");
    }
    for (uint32_t index = 0; index < kCustomEventChunkTestRecords; ++index)
    {
        wevent_t event;
        memoryZero(&event, sizeof(event));
        event.cb       = customEventChunkControl;
        event.userdata = &probe;
        event.privdata = (void *) (uintptr_t) index;
        require(wloopPostControlEvent(loop, &event), "failed to post chunked control event");
    }

    discard wloopProcessEvents(loop, 0);
    require(! probe.failed, "chunked custom events broke control-before-normal FIFO ordering");
    require(probe.controls == kCustomEventChunkTestRecords && probe.normals == kCustomEventChunkTestRecords,
            "chunked custom events lost a control or normal callback");
    wloopDestroy(&loop);
}

typedef struct custom_event_chunk_close_probe_s
{
    wloop_t *loop;
    uint32_t stopper_position;
    uint32_t runs;
    bool     failed;
} custom_event_chunk_close_probe_t;

static void customEventChunkClose(wevent_t *event)
{
    custom_event_chunk_close_probe_t *probe = weventGetUserdata(event);
    const uint32_t                    index = (uint32_t) (uintptr_t) event->privdata;
    if (index != probe->runs)
    {
        probe->failed = true;
    }
    ++probe->runs;
    if (index == probe->stopper_position)
    {
        require(wloopCloseNormalAdmission(probe->loop), "chunked custom-event stopper could not close admission");
    }
}

static void testChunkedCustomEventsCompleteAfterSeveralRequestPositions(env_t *env)
{
    /* Positions cover the start, middle, and end of the first 32-event copied
     * chunk without inspecting the queue's private backing storage. */
    const uint32_t positions[] = {0, 7, 31};
    for (uint32_t case_index = 0; case_index < ARRAY_SIZE(positions); ++case_index)
    {
        wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
        require(loop != NULL, "failed to create chunked custom-event closure fixture");

        custom_event_chunk_close_probe_t probe = {
            .loop             = loop,
            .stopper_position = positions[case_index],
        };
        for (uint32_t index = 0; index < kCustomEventChunkTestRecords; ++index)
        {
            wevent_t event;
            memoryZero(&event, sizeof(event));
            event.cb       = customEventChunkClose;
            event.userdata = &probe;
            event.privdata = (void *) (uintptr_t) index;
            require(wloopPostEvent(loop, &event), "failed to post chunked closure event");
        }

        discard wloopProcessEvents(loop, 0);
        require(! probe.failed, "chunked custom-event closure changed FIFO order");
        require(probe.runs == kCustomEventChunkTestRecords && ! wloopIsQuiescing(loop),
                "a requested stop interrupted a captured custom-event chunk");
        discard wloopProcessEvents(loop, 0);
        require(wloopIsQuiescing(loop) && probe.runs == kCustomEventChunkTestRecords,
                "the next checkpoint did not close chunked event dispatch");
        wloopDestroy(&loop);
    }
}

typedef struct custom_event_next_wake_probe_s
{
    wloop_t     *loop;
    unsigned int stage;
} custom_event_next_wake_probe_t;

static void customEventNextWake(wevent_t *event)
{
    custom_event_next_wake_probe_t *probe = weventGetUserdata(event);
    const uintptr_t                 index = (uintptr_t) event->privdata;

    if (index == 0)
    {
        require(probe->stage == 0, "recursive custom event entered the wrong wake batch");
        probe->stage = 1;
        wevent_t next;
        memoryZero(&next, sizeof(next));
        next.cb       = customEventNextWake;
        next.userdata = probe;
        next.privdata = (void *) 1;
        require(wloopPostEvent(probe->loop, &next), "recursive custom event was not accepted");
        return;
    }

    require(index == 1 && probe->stage == 1, "recursive custom event did not wait for the next captured wake");
    probe->stage = 2;
}

static void testRecursiveCustomEventUsesNextCapturedWake(env_t *env, bool from_control)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create recursive custom-event fixture");

    custom_event_next_wake_probe_t probe = {.loop = loop};
    wevent_t                       event;
    memoryZero(&event, sizeof(event));
    event.cb       = customEventNextWake;
    event.userdata = &probe;
    // Both queues must be captured before the first control callback runs.
    const bool posted = from_control ? wloopPostControlEvent(loop, &event) : wloopPostEvent(loop, &event);
    require(posted, "failed to post recursive custom-event root");

    discard wloopProcessEvents(loop, 0);
    require(probe.stage == 1, "recursive custom event joined its current captured wake");
    discard wloopProcessEvents(loop, 0);
    require(probe.stage == 2, "recursive custom event did not run on the next captured wake");
    wloopDestroy(&loop);
}

static void testControlCleanupDrainsAfterNormalAdmissionCloses(env_t *env)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);

    require(wloopRequestQuiesce(runner.loop), "failed to close normal admission for control cleanup");

    unsigned int runs = 0;
    wevent_t     event;
    memoryZero(&event, sizeof(event));
    event.cb       = controlCleanupCallback;
    event.userdata = &runs;

    require(wloopPostEvent(runner.loop, &event), "a request prematurely closed normal custom posting");
    discard wloopProcessEvents(runner.loop, 0);
    require(wloopIsQuiescing(runner.loop) && runs == 0, "a pre-turn request did not suppress the pending normal event");
    wio_t *reader = wioGet(runner.loop, runner.loop->eventfds[0]);
    require(reader != NULL && wioAdd(reader, NULL, WW_READ) < 0 && wioGetEvents(reader) == WW_READ,
            "closed admission must reject re-registration and preserve the existing wake reader");
    require(! wloopPostEvent(runner.loop, &event), "normal custom work was accepted after effective closure");
    require(wloopPostControlEvent(runner.loop, &event), "control cleanup was rejected after normal closure");
    wloopQuiesceNormalWork(runner.loop);
    require(runs == 1, "accepted control cleanup did not run exactly once before Quiesced");
    require(! wloopPostControlEvent(runner.loop, &event), "control cleanup was accepted after the drain boundary");

    runnerDestroy(&runner);
}

#if HAVE_EVENTFD
static thread_local bool fail_next_eventfd;

typedef struct wake_startup_race_s
{
    wloop_t *loop;
    wsem_t   allocating;
    wsem_t   stop_entered;
    int      allocated_fd;
    bool     stopped;
} wake_startup_race_t;

static thread_local wake_startup_race_t *wake_startup_race;

int __real_eventfd(unsigned int value, int flags);
int __wrap_eventfd(unsigned int value, int flags);

int __wrap_eventfd(unsigned int value, int flags)
{
    if (fail_next_eventfd)
    {
        fail_next_eventfd = false;
        errno             = EMFILE;
        return -1;
    }
    int fd = __real_eventfd(value, flags);
    if (wake_startup_race != NULL)
    {
        require(fd >= 0, "wake startup could not allocate its native descriptor");
        wake_startup_race->allocated_fd = fd;
        semaphorePost(&wake_startup_race->allocating);
        require(waitForSemaphore(&wake_startup_race->stop_entered), "the first stop requester did not start");
    }
    return fd;
}

static WTHREAD_ROUTINE(firstStopDuringWakeStartupMain) // NOLINT
{
    wake_startup_race_t *race = userdata;
    require(waitForSemaphore(&race->allocating), "the owner did not reach native wake construction");
    require(! mutexTryLock(&race->loop->custom_events_mutex), "owner wake construction did not hold the queue mutex");
    semaphorePost(&race->stop_entered);
    race->stopped = wloopRequestQuiesce(race->loop);
    return 0;
}

static void testFirstStopUsesOwnerStartupWake(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create the wake startup race loop");

    wake_startup_race_t race = {.loop = loop, .allocated_fd = -1};
    semaphoreInit(&race.allocating, 0);
    semaphoreInit(&race.stop_entered, 0);
    wthread_t requester;
    require(threadCreate(&requester, firstStopDuringWakeStartupMain, &race) == kWThreadErrorNone,
            "failed to start the wake startup requester");
    wake_startup_race         = &race;
    wloop_run_result_e result = wloopRun(loop);
    wake_startup_race         = NULL;
    threadJoin(requester);
    semaphoreDestroy(&race.stop_entered);
    semaphoreDestroy(&race.allocating);

    require(race.stopped && result == kWLoopRunQuiesced && race.allocated_fd >= 0 &&
                loop->eventfds[0] == race.allocated_fd && loop->eventfds[1] == race.allocated_fd && loop->nios == 1,
            "the first stop did not use the single owner-prepared wake channel");
    wloopQuiesceNormalWork(loop);
    wloopDestroy(&loop);
}

static void testOwnerWakePreparationHandlesNativeFailure(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL, "failed to create the native wake preparation fixture");

    fail_next_eventfd = true;
    require(! wloopPrepareWakeup(loop) && ! fail_next_eventfd && loop->eventfds[0] == -1 && loop->eventfds[1] == -1 &&
                loop->intern_nevents == 0 && loop->nios == 0 && loop->nactives == 0,
            "a failed eventfd allocation published a wake endpoint or watcher");
#if defined(OS_LINUX) && defined(EVENT_EPOLL)
    fail_next_registration = true;
    require(! wloopPrepareWakeup(loop) && ! fail_next_registration && loop->eventfds[0] == -1 &&
                loop->eventfds[1] == -1 && loop->intern_nevents == 0 && loop->nios == 0 && loop->nactives == 0,
            "a failed native poller registration published a wake endpoint or watcher");
#endif
    require(wloopPrepareWakeup(loop) && loop->eventfds[0] >= 0 && loop->eventfds[0] == loop->eventfds[1] &&
                loop->intern_nevents == 1 && loop->nios == 1 && loop->nactives == 1,
            "exclusive owner preparation did not recover from failed native setup");
    const int wake_fd = loop->eventfds[0];
    wloopDestroy(&loop);
    require(fcntl(wake_fd, F_GETFD) == -1 && errno == EBADF, "wake teardown retained its native eventfd");
}

typedef struct post_close_race_s
{
    wloop_t *loop;
    wsem_t   wake_entered;
    wsem_t   release_wake;
    wsem_t   contender_entered;
    bool     post_wins;
    bool     post_result;
    bool     request_result;
} post_close_race_t;

static thread_local post_close_race_t *wake_writer_race;
static thread_local int                refused_wake_write_fd = -1;

ssize_t __real_write(int fd, const void *buffer, size_t count);
ssize_t __wrap_write(int fd, const void *buffer, size_t count);

ssize_t __wrap_write(int fd, const void *buffer, size_t count)
{
    if (fd == refused_wake_write_fd)
    {
        refused_wake_write_fd = -1;
        errno                 = EBADF;
        return -1;
    }
    if (wake_writer_race != NULL && fd == wake_writer_race->loop->eventfds[1])
    {
        semaphorePost(&wake_writer_race->wake_entered);
        require(waitForSemaphore(&wake_writer_race->release_wake), "the wake writer was not released");
    }
    return __real_write(fd, buffer, count);
}

static void connectFromWake(wevent_t *event)
{
    wio_t          *io   = event->userdata;
    connect_race_t *race = wioGetContext(io);
    // A public asynchronous request may be refused. A subsequent owner failure
    // must publish terminal state even if the wake channel could not be armed.
    refused_wake_write_fd = event->loop->eventfds[1];
    require(wioCloseAsync(io) == -1 && refused_wake_write_fd == -1 && wioIsOpened(io) &&
                event_queue_empty(&event->loop->control_events),
            "a refused asynchronous close mutated owner state or hid its failure");
    require(wioConnect(io) == -1 && ! wioExists(event->loop, race->fd) && race->close_callbacks == 1,
            "a failed connect did not notify and retire inline");
}

static void testImmediateConnectErrorSettles(env_t *env, bool refuse_close_post)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare immediate connect error loop");
    const uint32_t initial_ios = wloopNIOS(loop);
    connect_race_t race        = {.fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)};
    require(race.fd >= 0, "could not allocate immediate connect error socket");
    wio_t     *io = wioGet(loop, race.fd);
    sockaddr_u address;
    require(io != NULL && sockaddrSetIpAddressPort(&address, "127.0.0.1", 1) == 0,
            "could not prepare immediate connect error WIO");
    wioSetPeerAddr(io, &address.sa, (int) sockaddrLen(&address));
    wioSetCallBackConnect(io, unexpectedConnectCallback);
    wioSetCallBackClose(io, connectRaceCloseCallback);
    weventSetUserData(io, &race);

    refused_native_connect_fd = race.fd;
    if (refuse_close_post)
    {
        wevent_t event = {.cb = connectFromWake, .userdata = io};
        require(wloopPostEvent(loop, &event) && wloopProcessEvents(loop, 0) >= 0, "could not run connect wake");
    }
    else
        require(wioConnect(io) == -1, "immediate connect error reported success");
    require(refused_native_connect_fd == -1 && race.close_error == ECONNREFUSED && ! wioExists(loop, race.fd) &&
                race.close_callbacks == 1 && event_queue_empty(&loop->control_events),
            "owner connect failure did not settle once inline");
    require(wloopCloseNormalAdmission(loop), "failed to close the immediate connect error loop");
    wloopQuiesceNormalWork(loop);
    require(! wioExists(loop, race.fd) && race.close_callbacks == 1 && wloopNIOS(loop) == initial_ios &&
                wloopNTimers(loop) == 0 && fcntl(race.fd, F_GETFD) == -1 && errno == EBADF,
            "immediate connect error retained a descriptor or repeated close");
    wloopDestroy(&loop);
}

static void unexpectedNormalQueueCallback(wevent_t *event)
{
    discard event;
    require(false, "dispatched a queued normal callback after closure");
}

static void rawNormalPost(post_close_race_t *race)
{
    wevent_t event    = {.cb = unexpectedNormalQueueCallback};
    race->post_result = wloopPostEvent(race->loop, &event);
}

static WTHREAD_ROUTINE(firstQueueTransactionMain) // NOLINT
{
    post_close_race_t *race = userdata;
    wake_writer_race        = race;
    if (race->post_wins)
    {
        rawNormalPost(race);
    }
    else
    {
        race->request_result = wloopCloseNormalAdmission(race->loop);
    }
    wake_writer_race = NULL;
    return 0;
}

static WTHREAD_ROUTINE(secondQueueTransactionMain) // NOLINT
{
    post_close_race_t *race = userdata;
    semaphorePost(&race->contender_entered);
    if (race->post_wins)
    {
        race->request_result = wloopCloseNormalAdmission(race->loop);
    }
    else
    {
        rawNormalPost(race);
    }
    return 0;
}

static void testNormalPostOrderedWithRequest(env_t *env, bool post_wins)
{
    loop_runner_t runner;
    runnerCreate(&runner, env);
    require(wloopPrepareWakeup(runner.loop), "failed to prepare the raw queue race loop");

    post_close_race_t race = {.loop = runner.loop, .post_wins = post_wins};
    semaphoreInit(&race.wake_entered, 0);
    semaphoreInit(&race.release_wake, 0);
    semaphoreInit(&race.contender_entered, 0);
    wthread_t first;
    require(threadCreate(&first, firstQueueTransactionMain, &race) == kWThreadErrorNone,
            "failed to start the first raw queue transaction");
    require(waitForSemaphore(&race.wake_entered), "the first queue transaction did not reach the wake write");
    require(! mutexTryLock(&runner.loop->custom_events_mutex) && wloopQuiesceRequested(runner.loop) == ! post_wins,
            "wake arming and stop publication did not share the queue mutex");

    wthread_t second;
    require(threadCreate(&second, secondQueueTransactionMain, &race) == kWThreadErrorNone,
            "failed to start the second raw queue transaction");
    require(waitForSemaphore(&race.contender_entered), "the second raw queue transaction did not start");
    semaphorePost(&race.release_wake);
    threadJoin(first);
    threadJoin(second);
    semaphoreDestroy(&race.contender_entered);
    semaphoreDestroy(&race.release_wake);
    semaphoreDestroy(&race.wake_entered);

    require(race.post_result && race.request_result && runner.loop->wakeup_pending &&
                runner.loop->custom_events.size == 1U,
            "a request transaction prematurely closed raw queue admission");
    runnerStart(&runner);
    require(waitForFlag(&runner.finished, 2000), "the queue race lost its stop wake");
    runnerJoin(&runner);
    require(runner.result == kWLoopRunQuiesced, "the loop did not honor the stop published by the queue race");
    wloopQuiesceNormalWork(runner.loop);
    require(event_queue_empty(&runner.loop->custom_events) && ! runner.loop->wakeup_pending,
            "quiescence left normal custom work or an armed wake behind");
    runnerDestroy(&runner);
}
#endif

static void requestQuiesceFromLastDeferred(void *userdata)
{
    require(wloopRequestQuiesce(userdata), "last deferred callback could not request quiescence");
}

static void testIdleExitReachesCheckpoint(env_t *env)
{
    const int flags[] = {WLOOP_FLAG_QUIT_WHEN_NO_ACTIVE_EVENTS,
                         WLOOP_FLAG_QUIT_WHEN_NO_ACTIVE_EVENTS | WLOOP_FLAG_RUN_ONCE};
    for (size_t mode = 0; mode < ARRAY_SIZE(flags); ++mode)
    {
        wloop_t         *loop     = wloopCreate(flags[mode], env->buffer_pool, 0);
        wloop_deferred_t deferred = {0};
        require(wloopDefer(loop, &deferred, requestQuiesceFromLastDeferred, loop),
                "could not queue the final deferred callback");
        const int result = wloopRun(loop);
        require(wloopQuiesceRequested(loop) && ! wloopDeferPending(&deferred),
                "the final deferred callback did not run");
        if (mode == 0)
        {
            require(result == kWLoopRunQuiesced && wloopIsQuiescing(loop),
                    "idle exit hid a quiescence request made by the final callback");
        }
        else
        {
            require(result == kWLoopRunNoEvents && ! wloopIsQuiescing(loop),
                    "run-once added a checkpoint after its admitted turn");
            require(wloopProcessEvents(loop, 0) == 0 && wloopIsQuiescing(loop),
                    "the next explicit step did not observe the run-once request");
        }
        wloopDestroy(&loop);
    }
}

static void testIdleFlagPreservesAcceptedCleanup(env_t *env)
{
    for (unsigned int run_mode = 0; run_mode < 2; ++run_mode)
    {
        wloop_t *loop = wloopCreate(WLOOP_FLAG_QUIT_WHEN_NO_ACTIVE_EVENTS, env->buffer_pool, 0);
        require(wloopPrepareWakeup(loop), "idle cleanup could not prepare its wake reader");
        int       peer = -1;
        wio_t    *io   = createSocketPairIO(loop, &peer);
        const int fd   = wioGetFD(io);
        require(loop->nactives == loop->intern_nevents && wioCloseAsync(io) == 0,
                "idle cleanup did not accept the queued close");
        if (run_mode)
        {
            require(wloopRun(loop) == kWLoopRunNoEvents, "idle run did not exit after its accepted cleanup");
        }
        else
        {
            require(wloopProcessEvents(loop, 0) >= 0 && wloopProcessEvents(loop, 0) >= 0,
                    "explicit idle cleanup steps failed");
        }
        require(! wioExists(loop, fd) && event_queue_empty(&loop->control_events),
                "the idle flag stranded an accepted asynchronous close");
        require(fcntl(fd, F_GETFD) == -1 && errno == EBADF, "accepted idle cleanup retained its descriptor");
        close(peer);
        wloopDestroy(&loop);
    }
}

static WTHREAD_ROUTINE(postForeignClose) // NOLINT
{
    require(wioCloseAsync(userdata) == 0, "foreign close request was refused");
    return 0;
}

static void testForeignCloseDuringReadiness(env_t *env)
{
    wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
    require(loop != NULL && wloopPrepareWakeup(loop), "could not prepare foreign close wake");
    const size_t baseline = masterpoolGetCheckedOut(env->wio_master);
    int          peer     = -1;
    wio_t       *io       = createSocketPairIO(loop, &peer);
    const int    fd       = wioGetFD(io);
    require(wioRead(io) == 0, "could not register foreign close target");

    // Keep ownership and identity stable until join. The owner can still
    // publish readiness while the foreign thread snapshots the identity.
    wthread_t poster;
    require(threadCreate(&poster, postForeignClose, io) == kWThreadErrorNone, "could not start close poster");
    EVENT_PENDING(io);
    EVENT_PENDING(io);
    threadJoin(poster);
    require(io->refc == 2 && loop->npendings == 1, "coalescing or posting acquired an extra reference");
    require(wloopProcessEvents(loop, 100) >= 0 && ! wioExists(loop, fd) && ! loop->npendings &&
                masterpoolGetCheckedOut(env->wio_master) == baseline && fcntl(fd, F_GETFD) == -1 && errno == EBADF,
            "async close did not retire pending readiness exactly once");
    close(peer);
    wloopDestroy(&loop);
}

static void testQuiescedCloseReleasesDescriptors(env_t *env)
{
    for (unsigned int mode = 0; mode < 4; ++mode)
    {
        const bool reused = (mode & 1U) != 0;
        const bool file   = mode >= 2;
        wloop_t   *loop   = wloopCreate(0, env->buffer_pool, 0);
        int        descriptors[2];
        require((file ? pipe(descriptors) : socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors)) == 0,
                "cleanup descriptor setup failed");
        const int fd = descriptors[0];
        if (reused)
        {
            wio_t *io = wioGet(loop, fd);
            require(io != NULL && wioClose(io) == 0, "initial descriptor close failed");
            const int replacement = file ? dup(descriptors[1]) : socket(AF_INET, SOCK_STREAM, 0);
            require(replacement >= 0, "replacement descriptor allocation failed");
            if (replacement != fd)
            {
                require(dup2(replacement, fd) == fd, "descriptor reuse setup failed");
                close(replacement);
            }
        }
        wloopBeginQuiesce(loop);
        require(wioGet(loop, fd) == NULL, "quiescence admitted normal descriptor registration");
        wClose(loop, fd);
        require(fcntl(fd, F_GETFD) == -1 && errno == EBADF,
                "wClose left a fresh or reused descriptor open after quiescence");
        close(descriptors[1]);
        wloopDestroy(&loop);
    }
}

static void nestedHighLevelClose(wio_t *io)
{
    unsigned int *callbacks = weventGetUserdata(io);
    ++*callbacks;
    const int fd = wioGetFD(io);
    require(fcntl(fd, F_GETFD) >= 0, "outer close released its descriptor before the close callback");
    wClose(io->loop, fd);
    require(fcntl(fd, F_GETFD) >= 0, "nested wClose released the outer close's descriptor");
}

static void testHighLevelClosePreservesActiveClose(env_t *env)
{
    for (unsigned int quiesce = 0; quiesce < 2; ++quiesce)
    {
        wloop_t     *loop      = wloopCreate(0, env->buffer_pool, 0);
        int          peer      = -1;
        wio_t       *io        = createSocketPairIO(loop, &peer);
        const int    fd        = wioGetFD(io);
        unsigned int callbacks = 0;
        weventSetUserData(io, &callbacks);
        wioSetCallBackClose(io, nestedHighLevelClose);
        if (quiesce)
            wloopBeginQuiesce(loop);
        wClose(loop, fd);
        require(callbacks == 1 && fcntl(fd, F_GETFD) == -1 && errno == EBADF,
                "high-level close did not settle the descriptor and callback exactly once");
        close(peer);
        wloopDestroy(&loop);
    }
}

static void testEmptyStreamWriteConsumesBuffer(env_t *env)
{
    for (unsigned int queued = 0; queued < 2; ++queued)
    {
        wloop_t *loop = wloopCreate(0, env->buffer_pool, 0);
        require(wloopPrepareWakeup(loop), "empty-write fixture could not prepare its wake reader");
        int                      peer  = -1;
        wio_t                   *io    = createSocketPairIO(loop, &peer);
        cross_loop_write_probe_t probe = {.target = io};
        weventSetUserData(io, &probe);
        wioSetCallBackWrite(io, crossLoopWriteCallback);
        wioSetCallBackClose(io, crossLoopCloseCallback);
        warmLargeBufferCache(env->buffer_pool, 3);
        const uint32_t cached_before = largeBufferCacheCount(env->buffer_pool);
        if (queued)
        {
            force_queue_fd = wioGetFD(io);
            require(wioWrite(io, makeWriteBuffer(env->buffer_pool, 4)) == 0,
                    "empty-write fixture did not retain the existing payload");
            force_queue_fd = -1;
        }
        require(wioWrite(io, makeWriteBuffer(env->buffer_pool, 0)) == 0 && ! wioIsClosed(io),
                "an empty stream write failed or closed its descriptor");
        require((size_t) write_queue_size(&io->write_queue) == queued && wioGetWriteBufSize(io) == 4U * queued &&
                    largeBufferCacheCount(env->buffer_pool) == cached_before - queued,
                "an empty stream write leaked its buffer or changed queued output");
        require(probe.write_callbacks == 0 && probe.close_callbacks == 0 && event_queue_empty(&loop->control_events),
                "an empty ordinary stream write emitted a completion or queued a close");
        if (queued)
        {
            require(wloopProcessEvents(loop, 0) >= 0 && write_queue_is_empty(&io->write_queue) &&
                        probe.write_callbacks == 1,
                    "empty-write handling disturbed the existing queued completion");
            char received[4];
            require(recv(peer, received, sizeof(received), MSG_DONTWAIT) == (ssize_t) sizeof(received) &&
                        memoryEqual(received, "wwww", sizeof(received)),
                    "empty-write handling changed the previously queued payload");
        }
        require(largeBufferCacheCount(env->buffer_pool) == cached_before,
                "empty-stream settlement did not return every transferred buffer");
        wioClose(io);
        close(peer);
        wloopDestroy(&loop);
    }
}

int main(void)
{
    testCaseSet("wloop_stop_request_test");
    env_t env;
    envSetup(&env);

#if defined(OS_LINUX) && defined(EVENT_EPOLL)
    testRejectedRegistrationPreservesLoopAccounting(&env);
    testAdmittedRegistrationPublishesAfterRequest(&env);
#endif
    testDirectWriteCallbackAdmission(&env);
    testCrossLoopCallbackCannotBorrowAdmission(&env);
    testAcceptedCrossLoopWriteBindsTargetAuthority(&env);
    testCustomEventAuthorityUsesDestinationLoop(&env);
    testWakeControlCallbackClearsNormalAuthority(&env);
    testHighLevelWriteRefusalReturnsBufferAndKeepsCallerFD(&env);
    testClosedAdmissionRejectsExistingQueueWrite(&env);
    testIdleExitReachesCheckpoint(&env);
    testIdleFlagPreservesAcceptedCleanup(&env);
    testForeignCloseDuringReadiness(&env);
    testQuiescedCloseReleasesDescriptors(&env);
    testHighLevelClosePreservesActiveClose(&env);
    testEmptyStreamWriteConsumesBuffer(&env);
    testAdmittedPartialWritePublishesAfterRequest(&env);
    testReplenishingWriteReturnsToCheckpoint(&env);
    testAdmittedTimerPublishesAfterRequest(&env, false);
    testAdmittedTimerPublishesAfterRequest(&env, true);
    testAdmittedIdlePublishesAfterRequest(&env);
    testAdmittedNativeConnectSettlesAfterRequest(&env);

    testNullLoop();
#if HAVE_EVENTFD
    testImmediateConnectErrorSettles(&env, false);
    testImmediateConnectErrorSettles(&env, true);
    testOwnerWakePreparationHandlesNativeFailure(&env);
    testFirstStopUsesOwnerStartupWake(&env);
    testNormalPostOrderedWithRequest(&env, true);
    testNormalPostOrderedWithRequest(&env, false);
#endif
    testFinalCustomEventTurnAndNextTurnCancellation(&env);
    testChunkedCustomEventsKeepControlFirstAndFIFO(&env);
    testChunkedCustomEventsCompleteAfterSeveralRequestPositions(&env);
    testRecursiveCustomEventUsesNextCapturedWake(&env, false);
    testRecursiveCustomEventUsesNextCapturedWake(&env, true);
    testControlCleanupDrainsAfterNormalAdmissionCloses(&env);
    testStopWakesBlockedLoop(&env);
    testStopBeforeRunIsHonored(&env);
    testRepeatedStopRequests(&env);
    testConcurrentRepeatedStopRequests(&env);
    testStopCoveredByExistingEventWake(&env);
    testFinalTurnTimerRemainsDeletable(&env);
    testReadinessBatchCompletesBeforeQuiescence(&env);
    testFirstStopRacesLoopStartup(&env);
    testStopRacingSelfExit(&env);

    envTeardown(&env);
    return 0;
}
