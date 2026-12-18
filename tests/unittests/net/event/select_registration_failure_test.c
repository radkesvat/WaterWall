/*
 * Covers: Verifies select registration failures close owned reads, listeners, and connections, roll back
 * connection state, and release borrowed event wrappers without closing their descriptors.
 * CTest: waterwall.select_registration_failure_unit
 */
#include "wevent.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "wwapi.h"

#include "threadsafe_generic_pool.h"
#include "wloop_internal.h"
#include "wsocket.h"

#include "fixtures/worker_registry_fixture.h"
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

static int  close_callback_count;
static bool force_high_eventfd;
static int  wrapped_eventfd_fd = -1;

int __wrap_connect(int socket_fd, const struct sockaddr *address, socklen_t address_len);
int __real_eventfd(unsigned int initval, int flags);
int __wrap_eventfd(unsigned int initval, int flags);

int __wrap_connect(int socket_fd, const struct sockaddr *address, socklen_t address_len)
{
    discard socket_fd;
    discard address;
    discard address_len;

    errno = EINPROGRESS;
    return -1;
}

int __wrap_eventfd(unsigned int initval, int flags)
{
    int fd = __real_eventfd(initval, flags);
    if (fd < 0 || ! force_high_eventfd)
    {
        return fd;
    }

    int high_fd = fcntl(fd, F_DUPFD, FD_SETSIZE);
    close(fd);
    wrapped_eventfd_fd = high_fd;
    return high_fd;
}


static int createHighDescriptor(void)
{
    int socket_fd = (int) socket(AF_INET, SOCK_DGRAM, 0);
    require(socket_fd >= 0, "failed to create test socket");

    int high_fd = fcntl(socket_fd, F_DUPFD, FD_SETSIZE);
    closesocket(socket_fd);
    require(high_fd >= FD_SETSIZE, "failed to duplicate socket beyond FD_SETSIZE");
    return high_fd;
}

static void onClose(wio_t *io)
{
    require(wioIsClosed(io) && wioGetFD(io) >= 0 && ! wloopCurrentThreadInNormalCallback(io->loop),
            "registration failure lost its descriptor or notified under normal authority");
    close_callback_count++;
}

static void failRegistrationsInWake(wevent_t *event)
{
    int      *fds    = event->userdata;
    const int before = close_callback_count;
    for (unsigned index = 0; index < 3; ++index)
    {
        fds[index] = createHighDescriptor();
        wio_t *io  = wioGet(event->loop, fds[index]);
        require(io != NULL, "could not adopt the high descriptor in the wake");
        wioSetCallBackClose(io, onClose);
        int result = index == 0 ? wioRead(io) : index == 1 ? wioAccept(io) : wioConnect(io);
        require(result == -ERANGE && wioGetError(io) == ERANGE && wioIsClosed(io) && ! io->accept && ! io->connect &&
                    io->connect_timer == NULL,
                "rejected registration left a usable socket, active watcher or timer");
        wioFree(io);
        require(close_callback_count == before && fcntl(fds[index], F_GETFD) >= 0,
                "registration failure interrupted the captured callback");
    }
}

int main(void)
{
    testCaseSet("select_registration_failure_test");
    struct rlimit descriptor_limit;
    require(getrlimit(RLIMIT_NOFILE, &descriptor_limit) == 0, "failed to read descriptor limit");
    if (descriptor_limit.rlim_cur <= FD_SETSIZE)
    {
        fprintf(stderr, "SKIP: descriptor limit does not permit an fd beyond FD_SETSIZE\n");
        return 0;
    }

    master_pool_t *large_master  = masterpoolCreateWithCapacity(8);
    master_pool_t *small_master  = masterpoolCreateWithCapacity(8);
    master_pool_t *medium_master = masterpoolCreateWithCapacity(8);
    master_pool_t *splice_master = masterpoolCreateWithCapacity(8);
    master_pool_t *wio_master    = masterpoolCreateWithCapacity(8);
    buffer_pool_t *buffer_pool   = bufferpoolCreate(
        large_master, medium_master, small_master, 8, 8192, MEDIUM_BUFFER_SIZE_RAM_HIGH, 1024, 8192, 8192);
    threadsafe_generic_pool_t *wio_pool =
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(wio_master, sizeof(wio_t), 8);
    threadsafe_generic_pool_t *wio_pools[] = {wio_pool};

    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;
    testWorkerRegistryInstall(&g_test_worker_registry);
    GSTATE.shortcut_wios_pools = wio_pools;
    testWorkerBindWID(0);

    wloop_t *loop = wloopCreate(WLOOP_FLAG_RUN_ONCE, buffer_pool, 0);
    require(loop != NULL, "failed to create select test event loop");

    int    owned_fd = createHighDescriptor();
    wio_t *owned_io = wioGet(loop, owned_fd);
    wioSetCallBackClose(owned_io, onClose);

    require(wioRead(owned_io) == -ERANGE, "owned high descriptor registration did not fail");
    require(wioGetError(owned_io) == ERANGE, "registration error was not recorded on owned io");
    require(close_callback_count == 1, "rejected owned io did not invoke its close callback");
    require(fcntl(owned_fd, F_GETFD) == -1 && errno == EBADF, "rejected owned descriptor remained open");

    int    accept_fd = createHighDescriptor();
    wio_t *accept_io = wioGet(loop, accept_fd);
    wioSetCallBackClose(accept_io, onClose);

    require(wioAccept(accept_io) == -ERANGE, "high listener registration did not fail");
    require(accept_io->accept == 0, "failed listener registration retained accept state");
    require(close_callback_count == 2, "rejected listener did not invoke its close callback");
    require(fcntl(accept_fd, F_GETFD) == -1 && errno == EBADF, "rejected listener descriptor remained open");

    int        connect_fd = createHighDescriptor();
    wio_t     *connect_io = wioGet(loop, connect_fd);
    sockaddr_u peer_addr;
    memoryZero(&peer_addr, sizeof(peer_addr));
    require(sockaddrSetIpAddressPort(&peer_addr, "127.0.0.1", 9) == 0, "failed to prepare connect address");
    wioSetPeerAddr(connect_io, &peer_addr.sa, (int) sockaddrLen(&peer_addr));
    wioSetCallBackClose(connect_io, onClose);

    require(wioConnect(connect_io) == -ERANGE, "high connection registration did not fail");
    require(connect_io->connect == 0, "failed connection registration retained connect state");
    require(connect_io->connect_timer == NULL, "failed connection registration retained its timeout");
    require(close_callback_count == 3, "rejected connection did not invoke its close callback");
    require(fcntl(connect_fd, F_GETFD) == -1 && errno == EBADF, "rejected connection descriptor remained open");

    int    borrowed_fd = createHighDescriptor();
    wio_t *borrowed_io = wioGetBorrowed(loop, borrowed_fd);

    require(borrowed_io != NULL && wioAdd(borrowed_io, NULL, WW_READ) == -ERANGE,
            "borrowed high descriptor registration did not fail");
    require(wioGetError(borrowed_io) == ERANGE, "registration error was not recorded on borrowed io");
    wioReleaseNoClose(borrowed_io);
    require(fcntl(borrowed_fd, F_GETFD) != -1, "borrowed descriptor was closed with its rejected event wrapper");
    closesocket(borrowed_fd);

    int high_level_fd = createHighDescriptor();
    require(wRead(loop, high_level_fd, NULL) == NULL, "high-level read accepted a high descriptor");
    require(fcntl(high_level_fd, F_GETFD) == -1 && errno == EBADF,
            "high-level read did not close its rejected descriptor");

    if (descriptor_limit.rlim_cur >= FD_SETSIZE + 3U)
    {
        int       fds[3];
        wevent_t  event  = {.cb = failRegistrationsInWake, .userdata = fds};
        const int before = close_callback_count;
        require(wloopPostEvent(loop, &event) && wloopProcessEvents(loop, 100) >= 0 &&
                    close_callback_count == before + 3,
                "registration failures did not settle once at callback return");
        for (size_t i = 0; i < ARRAY_SIZE(fds); ++i)
            require(! wioExists(loop, fds[i]) && fcntl(fds[i], F_GETFD) == -1 && errno == EBADF,
                    "registration failure retained a WIO or descriptor");
    }

    wloopDestroy(&loop);

    loop = wloopCreate(WLOOP_FLAG_RUN_ONCE, buffer_pool, 0);
    require(loop != NULL, "failed to create event loop for wakeup registration failure");

    force_high_eventfd = true;
    int run_result     = wloopRun(loop);
    force_high_eventfd = false;

    require(run_result == kWLoopRunErrorWakeupInit, "event loop did not report wakeup registration failure");
    require(wloopStatus(loop) == WLOOP_STATUS_STOP, "failed event loop did not return to STOP status");
    require(loop->loop_cnt == 0, "failed event loop still entered its processing loop");
    require(loop->intern_nevents == 0, "failed event loop counted an unregistered internal wakeup event");
    require(loop->eventfds[0] == -1 && loop->eventfds[1] == -1, "failed event loop retained wakeup descriptors");
    require(wrapped_eventfd_fd >= FD_SETSIZE, "eventfd wrapper did not return a high descriptor");
    require(fcntl(wrapped_eventfd_fd, F_GETFD) == -1 && errno == EBADF,
            "rejected eventfd wakeup descriptor remained open");
    wloopDestroy(&loop);
    GSTATE.shortcut_wios_pools = NULL;

    threadsafegenericpoolDestroy(wio_pool);
    bufferpoolDestroy(buffer_pool);

    masterpoolMakeEmpty(wio_master);
    masterpoolMakeEmpty(large_master);
    masterpoolMakeEmpty(small_master);
    masterpoolMakeEmpty(medium_master);
    masterpoolMakeEmpty(splice_master);
    masterpoolDestroy(wio_master);
    masterpoolDestroy(large_master);
    masterpoolDestroy(small_master);
    masterpoolDestroy(medium_master);
    masterpoolDestroy(splice_master);
    return 0;
}
