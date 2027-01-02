/*
 * Covers: wio fd.
 * Cases: testOwnedDescriptor, testNoClose, testFileDescriptor, testPrimaryDescriptorZero,
 * testCloseCallback, testPendingDescriptorReuse, testPendingDetachRejected, testPipeDescriptorZero; the
 * driver lists the remaining cases
 * CTest: waterwall.wio_fd_no_splice_unit; waterwall.wio_fd_unit
 * Organization: Descriptor ownership, adaptive TCP receive tiers, private splice pipes, queue charges
 * and read/write mode changes share one event-loop fixture and the same syscall substitutions; each
 * case resets those observations.
 */
#include "buffer_queue.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "fixtures/worker_registry_fixture.h"
#include "loggers/internal_logger.h"
#include "splice_buffer.h"
#include "threadsafe_generic_pool.h"
#include "werr.h"
#include "wevent.h"
#include "wloop_internal.h"

#include <fcntl.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct test_env_s
{
    test_worker_registry_t     registry;
    master_pool_t             *masters[5];
    buffer_pool_t             *buffers;
    buffer_pool_t             *buffer_pools[1];
    threadsafe_generic_pool_t *wios;
    threadsafe_generic_pool_t *wio_pools[1];
    wloop_t                   *loop;
} test_env_t;

static wio_t       *peer_shutdown_test_io;
static bool         peer_shutdown_detection_enabled, peer_shutdown_result;
static int          peer_shutdown_error;
static unsigned int peer_shutdown_queries;
bool                __wrap_tcpSocketPeerHasWriteShutdown(int fd);

bool __wrap_tcpSocketPeerHasWriteShutdown(int fd)
{
    require(peer_shutdown_test_io != NULL && fd == wioGetFD(peer_shutdown_test_io),
            "unexpected peer shutdown query outside its fixture");
    require(peer_shutdown_detection_enabled && peer_shutdown_queries++ == 0,
            "peer shutdown query ignored opt-in or repeated after EOF");
    require(wioHasReadEOF(peer_shutdown_test_io) && ! wioHasPeerWriteShutdown(peer_shutdown_test_io) &&
                wioGetError(peer_shutdown_test_io) == 0 && wioIsOpened(peer_shutdown_test_io) &&
                fcntl(fd, F_GETFD) >= 0 && wioGetWriteBufSize(peer_shutdown_test_io) != 0,
            "peer shutdown query did not precede the EOF close decision with pending output");
    if (peer_shutdown_error != 0)
        errno = peer_shutdown_error;
    return peer_shutdown_result;
}

static int          read_test_fd = -1;
static unsigned int socket_read_queries;
int                 __real_ioctl(int fd, unsigned long request, ...);
int                 __wrap_ioctl(int fd, unsigned long request, ...);

int __wrap_ioctl(int fd, unsigned long request, ...)
{
    va_list args;
    va_start(args, request);
    void *arg = va_arg(args, void *);
    va_end(args);
    if (fd == read_test_fd && request == FIONREAD)
        ++socket_read_queries;
    return __real_ioctl(fd, request, arg);
}

#if WW_HAVE_SPLICE
static unsigned int splice_reuse_checks;
bool                __real_sbufSpliceIsReusable(const sbuf_t *buf);
bool                __wrap_sbufSpliceIsReusable(const sbuf_t *buf);

bool __wrap_sbufSpliceIsReusable(const sbuf_t *buf)
{
    ++splice_reuse_checks;
    return __real_sbufSpliceIsReusable(buf);
}

static bool fail_queue_allocation;
void       *__real_memoryReAllocate(void *ptr, size_t size);
void       *__wrap_memoryReAllocate(void *ptr, size_t size);

void *__wrap_memoryReAllocate(void *ptr, size_t size)
{
    if (fail_queue_allocation)
    {
        fail_queue_allocation = false;
        return NULL;
    }
    return __real_memoryReAllocate(ptr, size);
}

static bool         fail_pipe;
static int          fail_nonblocking_fd = -1;
static unsigned int pipe_calls;
static bool         mock_pipe_capacity;
static int          pipe_capacity = 65536, pipe_query_error, pipe_growth_error, pipe_requested_capacity;
static unsigned int pipe_query_calls, pipe_growth_calls;
int __real_fcntl(int fd, int command, ...);
int __wrap_fcntl(int fd, int command, ...);

int __wrap_fcntl(int fd, int command, ...)
{
    switch (command)
    {
    case F_GETPIPE_SZ:
        ++pipe_query_calls;
        if (mock_pipe_capacity)
        {
            if (pipe_query_error != 0)
            {
                errno = pipe_query_error;
                return -1;
            }
            return pipe_capacity;
        }
        return __real_fcntl(fd, command);
    case F_GETFD:
    case F_GETFL:
        return __real_fcntl(fd, command);
    case F_SETPIPE_SZ:
    case F_SETFD:
    case F_SETFL: {
        va_list args;
        va_start(args, command);
        int value = va_arg(args, int);
        va_end(args);
        if (command == F_SETFL && fd == fail_nonblocking_fd && (value & O_NONBLOCK) != 0)
        {
            fail_nonblocking_fd = -1;
            errno               = EPERM;
            return -1;
        }
        if (command == F_SETPIPE_SZ)
        {
            ++pipe_growth_calls;
            pipe_requested_capacity = value;
            if (mock_pipe_capacity)
            {
                if (pipe_growth_error != 0)
                {
                    errno = pipe_growth_error;
                    return -1;
                }
                return pipe_capacity = value;
            }
        }
        return __real_fcntl(fd, command, value);
    }
    default:
        fprintf(stderr, "unexpected fcntl command in pipe fixture: %d\n", command);
        abort();
    }
}

static int          splice_read_error;
static size_t       splice_read_limit = SIZE_MAX;
static bool         splice_read_eof;
static unsigned int splice_read_calls;
static size_t       splice_read_requested;
static int          last_splice_read_pipe = -1;
static wloop_t     *quiesce_after_splice_read;
static int          pipe_read_fd    = -1, pipe_read_error;
static size_t       pipe_read_limit = SIZE_MAX;
static unsigned int pipe_read_calls, pipe_read_error_after;
ssize_t             __real_read(int fd, void *buf, size_t count);
ssize_t             __wrap_read(int fd, void *buf, size_t count);
ssize_t             __wrap_read(int fd, void *buf, size_t count)
{
    if (fd == pipe_read_fd)
    {
        if (pipe_read_calls++ >= pipe_read_error_after && pipe_read_error != 0)
        {
            errno           = pipe_read_error;
            pipe_read_error = 0;
            return -1;
        }
        count = min(count, pipe_read_limit);
    }
    return __real_read(fd, buf, count);
}
static int    write_test_fd = -1;
static size_t send_limit = SIZE_MAX, splice_limit = SIZE_MAX;
static int    send_error, splice_error;
static bool         observe_write_flags;
static int          observed_send_flags[32];
static unsigned int observed_send_count, observed_splice_count, observed_splice_flags[32];
ssize_t       __real_splice(int in, off_t *in_offset, int out, off_t *out_offset, size_t len, unsigned int flags);
ssize_t       __wrap_splice(int in, off_t *in_offset, int out, off_t *out_offset, size_t len, unsigned int flags);
int         __real_pipe2(int pipefd[2], int flags);
int         __wrap_pipe2(int pipefd[2], int flags);

int __wrap_pipe2(int pipefd[2], int flags)
{
    ++pipe_calls;
    if (fail_pipe)
    {
        fail_pipe = false;
        errno     = EMFILE;
        return -1;
    }
    return __real_pipe2(pipefd, flags);
}

ssize_t __wrap_splice(int in, off_t *in_offset, int out, off_t *out_offset, size_t len, unsigned int flags)
{
    if (in == pipe_read_fd)
    {
        /* Keep read fault injection effective when discard prefers splice. */
        errno = EINVAL;
        return -1;
    }
    if (in == read_test_fd)
    {
        ++splice_read_calls;
        splice_read_requested = len;
        last_splice_read_pipe = out;
        if (splice_read_error != 0)
        {
            errno             = splice_read_error;
            splice_read_error = 0;
            return -1;
        }
        if (splice_read_eof)
        {
            splice_read_eof = false;
            return 0;
        }
        const ssize_t moved = __real_splice(in, in_offset, out, out_offset, min(len, splice_read_limit), flags);
        if (moved > 0 && quiesce_after_splice_read != NULL)
        {
            wloopRequestQuiesce(quiesce_after_splice_read);
            quiesce_after_splice_read = NULL;
        }
        return moved;
    }
    if (out == write_test_fd)
    {
        if (observe_write_flags)
        {
            require(observed_splice_count < 32, "too many splices in write flag fixture");
            observed_splice_flags[observed_splice_count++] = flags;
        }
        if (splice_error != 0)
        {
            errno        = splice_error;
            splice_error = 0;
            return -1;
        }
        len = min(len, splice_limit);
    }
    return __real_splice(in, in_offset, out, out_offset, len, flags);
}
#endif

static bool controlled_eof;
static bool stall_output;
ssize_t     __real_send(int fd, const void *buf, size_t len, int flags);
ssize_t     __wrap_send(int fd, const void *buf, size_t len, int flags);
ssize_t     __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    if (controlled_eof)
    {
        if (stall_output)
        {
            errno = EAGAIN;
            return -1;
        }
        return write(fd, buf, len);
    }
#if WW_HAVE_SPLICE
    if (fd == write_test_fd)
    {
        if (observe_write_flags)
        {
            require(observed_send_count < 32, "too many sends in write flag fixture");
            observed_send_flags[observed_send_count++] = flags;
        }
        if (send_error != 0)
        {
            errno      = send_error;
            send_error = 0;
            return -1;
        }
        len = min(len, send_limit);
    }
#endif
    return __real_send(fd, buf, len, flags);
}

static void requireClosed(int fd)
{
    errno = 0;
    require(fcntl(fd, F_GETFD) == -1 && errno == EBADF, "descriptor survived the final release");
}

static void setupWithBufferSizes(test_env_t *env, uint32_t large_size, uint32_t medium_size, uint32_t small_size)
{
    memoryZero(env, sizeof(*env));
#if WW_HAVE_SPLICE
    const uint32_t pipe_size = (uint32_t) sysconf(_SC_PAGESIZE) * 16U;
    require(sbufSplicePoolInitialize((uint64_t) pipe_size * 16U, pipe_size, 16, 64),
            "failed to initialize WIO test pipe inventory");
#endif
    GSTATE.workers_count = 1;
    testWorkerRegistryInstall(&env->registry);
    testWorkerBindWID(0);
    for (size_t i = 0; i < ARRAY_SIZE(env->masters); ++i)
    {
        env->masters[i] = masterpoolCreateWithCapacity(8);
        require(env->masters[i] != NULL, "failed to create test master pool");
    }
    const uint32_t splice_payload_limit = large_size >= LARGE_BUFFER_SIZE_RAM_LOW ? SPLICE_PAYLOAD_LIMIT : large_size;

    env->buffers = bufferpoolCreate(env->masters[0],
                                    env->masters[4],
                                    env->masters[1],
                                    4,
                                    large_size,
                                    medium_size,
                                    small_size,
                                    splice_payload_limit,
                                    max(large_size, splice_payload_limit));
    env->wios    = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->masters[3], sizeof(wio_t), 4);
    require(env->buffers != NULL && env->wios != NULL, "failed to create test pools");
    bufferpoolUpdateAllocationPaddings(env->buffers, 0, 0, 0, 64);
    require(bufferpoolGetSplicePayloadLimit(env->buffers) == splice_payload_limit,
            "pool lost explicit splice setting, including on unsupported builds");
    env->buffer_pools[0]         = env->buffers;
    GSTATE.shortcut_buffer_pools = env->buffer_pools;
    env->wio_pools[0]            = env->wios;
    GSTATE.shortcut_wios_pools   = env->wio_pools;
    env->loop                    = wloopCreate(WLOOP_FLAG_RUN_ONCE, env->buffers, 0);
    require(env->loop != NULL, "failed to create test loop");
}

static void setupWithBufferSize(test_env_t *env, uint32_t large_size)
{
    setupWithBufferSizes(env, large_size, MEDIUM_BUFFER_SIZE_RAM_HIGH, 1024);
}

static void setup(test_env_t *env)
{
    setupWithBufferSize(env, 4096);
}

static void teardown(test_env_t *env)
{
    wloopDestroy(&env->loop);
    require(masterpoolGetCheckedOut(env->masters[3]) == 0, "loop cleanup retained a live WIO allocation");
    GSTATE.shortcut_wios_pools = NULL;
    threadsafegenericpoolDestroy(env->wios);
    bufferpoolDestroy(env->buffers);
    GSTATE.shortcut_buffer_pools = NULL;
    for (size_t i = 0; i < ARRAY_SIZE(env->masters); ++i)
    {
        masterpoolMakeEmpty(env->masters[i]);
        masterpoolDestroy(env->masters[i]);
    }
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&env->registry);
#if WW_HAVE_SPLICE
    sbufSplicePoolDestroy();
#endif
}

static wio_t *socketIO(test_env_t *env, int sockets[2])
{
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "failed to create socket pair");
    wio_t *io = wioGet(env->loop, sockets[0]);
    require(io != NULL && wioIsOpened(io), "failed to wrap descriptor");
    require(wioGetFD(io) == sockets[0], "new WIO did not adopt its descriptor");
    require(! wioHasReadEOF(io) && ! wioHasPeerWriteShutdown(io), "new or reused WIO inherited peer shutdown state");
    return io;
}

static void observeLocalClose(wio_t *io)
{
    require(! wioHasReadEOF(io) && ! wioHasPeerWriteShutdown(io), "local close was reported as peer shutdown");
    require(wioAdd(io, NULL, WW_READ) == -1, "closed WIO accepted new watcher interest");
}

static void testOwnedDescriptor(test_env_t *env)
{
    int    sockets[2];
    wio_t *io = socketIO(env, sockets);
    const uint32_t id = wioGetID(io);
    wioSetCallBackClose(io, observeLocalClose);
    wioSetPeerWriteShutdownDetection(io, true);
    weventSetUserData(io, sockets);
    weventSetPriority(io, WEVENT_HIGH_PRIORITY);
#if WW_HAVE_SPLICE
    sbuf_t *pipe_buf = sbufSplicePoolGet(64);
    require(pipe_buf != NULL, "pipe inventory lease failed");
    const int reader = sbufSpliceMetadata(pipe_buf).pipefd[0];
    const int writer = sbufSpliceMetadata(pipe_buf).pipefd[1];
    require((fcntl(reader, F_GETFL) & O_NONBLOCK) && (fcntl(writer, F_GETFL) & O_NONBLOCK), "splice pipe is blocking");
    require((fcntl(reader, F_GETFD) & FD_CLOEXEC) && (fcntl(writer, F_GETFD) & FD_CLOEXEC),
            "splice pipe is inheritable across exec");
#else
    require(wioEnableSplice(io) == -1 && errno == ENOSYS, "unsupported splice mode did not fail");
    require(sbufSplicePoolGet(64) == NULL && errno == ENOSYS, "unsupported inventory checkout succeeded");
    for (unsigned int i = 0; i < 2; ++i)
        require(bufferpoolGetSpliceBuffer(env->buffers) == NULL && errno == ENOSYS,
                "unsupported splice checkout did not return ENOSYS");
#endif
    require(wioClose(io) == 0 && ! wioExists(env->loop, sockets[0]), "WIO close retained its descriptor slot");
    requireClosed(sockets[0]);
#if WW_HAVE_SPLICE
    char byte = 'x';
    require(write(writer, &byte, 1) == 1 && read(reader, &byte, 1) == 1, "retained pipe stopped working");
    sbufDestroySplice(pipe_buf);
    require(fcntl(reader, F_GETFD) >= 0 && fcntl(writer, F_GETFD) >= 0,
            "wrapper destruction closed healthy inventory descriptors");
#endif

    require(dup2(sockets[1], sockets[0]) == sockets[0], "failed to reuse descriptor number");
    wio_t *reused = wioGet(env->loop, sockets[0]);
    require(reused != NULL && wioGetID(reused) != id && wioGetFD(reused) == sockets[0] &&
                weventGetUserdata(reused) == NULL && weventGetPriority(reused) == WEVENT_NORMAL_PRIORITY,
            "reused WIO retained the previous descriptor's context or priority");
    wioSetPeerWriteShutdownDetection(reused, true);
    wioSetCallBackClose(reused, observeLocalClose);
    wioCloseWithError(reused, ECONNRESET);
    requireClosed(sockets[0]);
    close(sockets[1]);
}

static void testNoClose(test_env_t *env)
{
    int    sockets[2];
    wio_t *io = socketIO(env, sockets);
#if WW_HAVE_SPLICE
    sbuf_t *pipe_buf = sbufSplicePoolGet(64);
    require(pipe_buf != NULL, "failed to create no-close pipe");
    int reader = sbufSpliceMetadata(pipe_buf).pipefd[0], writer = sbufSpliceMetadata(pipe_buf).pipefd[1];
#endif
    wioReleaseNoClose(io);
    require(! wioExists(env->loop, sockets[0]), "watcher release retained its array slot");
    require(fcntl(sockets[0], F_GETFD) >= 0, "watcher release closed the external descriptor");
#if WW_HAVE_SPLICE
    sbufDestroySplice(pipe_buf);
    require(fcntl(reader, F_GETFD) >= 0 && fcntl(writer, F_GETFD) >= 0,
            "wrapper destruction closed healthy inventory descriptors");
#endif
    char byte = 'x';
    require(send(sockets[0], &byte, 1, 0) == 1 && recv(sockets[1], &byte, 1, 0) == 1,
            "released external socket stopped working");
    close(sockets[0]);
    close(sockets[1]);
}

static void attachBorrowedWatcher(wevent_t *event)
{
    const int *sockets = event->userdata;
    wloop_t   *loop    = event->loop;
#if WW_HAVE_SPLICE
    // Both endpoints are valid. Only the watcher setup is refused.
    fail_nonblocking_fd = sockets[0];
    require(wioGetBorrowed(loop, sockets[0]) == NULL && fail_nonblocking_fd == -1 && ! wioExists(loop, sockets[0]) &&
                fcntl(sockets[0], F_GETFD) >= 0,
            "nonblocking refusal took ownership of an external descriptor");
    fail_nonblocking_fd = sockets[1];
    require(wioGet(loop, sockets[1]) == NULL && errno == EPERM && fail_nonblocking_fd == -1 &&
                ! wioExists(loop, sockets[1]) && fcntl(sockets[1], F_GETFD) >= 0,
            "nonblocking refusal took ownership of the caller's descriptor");
#endif
    wio_t *watch = wioGetBorrowed(loop, sockets[0]);
    require(watch != NULL && wioIsOpened(watch) && wioGetFD(watch) == sockets[0] && wioAdd(watch, NULL, WW_READ) == 0,
            "borrowed descriptor could not be watched after refusal");
    wClose(loop, sockets[0]);
    require(wioIsOpened(watch) && wioGet(loop, sockets[0]) == NULL && wioGetBorrowed(loop, sockets[0]) == NULL,
            "an occupied borrowed watcher was taken over");
    wioReleaseNoClose(watch);
    require(! wioExists(loop, sockets[0]) && wioGetBorrowed(loop, sockets[0]) != NULL,
            "released watcher did not permit immediate reuse");
}

static void testBorrowedWatcher(void)
{
    test_env_t env;
    setup(&env);
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "could not create borrowed socket pair");
    wevent_t event = {.cb = attachBorrowedWatcher, .userdata = sockets};
    require(wloopPostEvent(env.loop, &event) && wloopProcessEvents(env.loop, 100) >= 0 &&
                wioExists(env.loop, sockets[0]) && fcntl(sockets[0], F_GETFD) >= 0,
            "callback exit closed the borrowed socket");
    teardown(&env);
    require(close(sockets[1]) == 0, "loop cleanup closed a descriptor after adoption failed");
    require(close(sockets[0]) == 0, "raw loop cleanup closed a borrowed descriptor");
}

static void closeUnregisteredOnDestroy(wio_t *io)
{
    const int fd = *(const int *) wioGetContext(io);
    require(wloopIsQuiescing(io->loop) && fd < wioGetFD(io), "cleanup did not revisit an earlier slot");
    wClose(io->loop, fd);
    require(! wioExists(io->loop, fd), "cleanup retained an unregistered descriptor");
    requireClosed(fd);
}

static void testAdoptionDuringLoopDestroy(void)
{
    test_env_t env;
    setup(&env);
    int earlier[2], later[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, earlier) == 0, "could not create teardown socket pair");
    wio_t *io = socketIO(&env, later);
    wioSetContext(io, earlier);
    wioSetCallBackClose(io, closeUnregisteredOnDestroy);
    teardown(&env);
    requireClosed(earlier[0]);
    requireClosed(later[0]);
    close(earlier[1]);
    close(later[1]);
}

static void testFileDescriptor(test_env_t *env)
{
    int pair[2];
    require(pipe(pair) == 0, "failed to create a non-socket descriptor");
    wio_t *io = wioGet(env->loop, pair[0]);
    require(io != NULL && wioGetFD(io) == pair[0] && ! (wioGetType(io) & WIO_TYPE_SOCKET),
            "non-socket descriptor was not adopted correctly");
    wioClose(io);
    require(! wioExists(env->loop, pair[0]), "non-socket close retained the descriptor");
    requireClosed(pair[0]);
    require(fcntl(pair[1], F_GETFD) >= 0, "closing the reader closed an unrelated descriptor");
    close(pair[1]);
}

static void testPrimaryDescriptorZero(void)
{
    pid_t child = fork();
    require(child >= 0, "failed to fork primary descriptor-zero fixture");
    if (child == 0)
    {
        test_env_t env;
        setup(&env);
        close(STDIN_FILENO);
        int    sockets[2];
        wio_t *io = socketIO(&env, sockets);
        require(sockets[0] == STDIN_FILENO && wioGetFD(io) == STDIN_FILENO,
                "descriptor zero was treated as uninitialized");
        wioClose(io);
        require(! wioExists(env.loop, STDIN_FILENO), "descriptor-zero close failed to invalidate the WIO");
        requireClosed(STDIN_FILENO);
        close(sockets[1]);
        teardown(&env);
        _Exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "primary descriptor-zero fixture failed");
}

static int    callback_fd;
static wio_t *callback_io;
static void   closeAgain(wio_t *io)
{
    const int fd = wioGetFD(io);
    wioClose(io);
    require(wioGetFD(io) == fd && fcntl(fd, F_GETFD) >= 0, "close callback lost its descriptor too early");
    require(wioGet(io->loop, fd) == NULL, "closing WIO was reinitialized inside its callback");
    callback_io = wioGet(io->loop, callback_fd);
    require(callback_io != NULL && callback_io != io, "closing WIO was pooled before its callback returned");
}

static void testCloseCallback(test_env_t *env, bool terminal_write)
{
    int    sockets[2], other[2];
    wio_t *io = socketIO(env, sockets);
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, other) == 0, "failed to create callback sockets");
    callback_fd = other[0];
    callback_io = NULL;
    if (terminal_write)
    {
        require(shutdown(sockets[1], SHUT_RD) == 0, "could not stop peer reads");
        wioSetCallBackClose(io, closeAgain);
        sbuf_t *buf = bufferpoolGetSmallBuffer(env->buffers);
        sbufAppendBytesInPlace(buf, "x", 1);
        wloopEnterOperation();
        require(wioWrite(io, buf) == kWioWriteTerminal && callback_io != NULL,
                "terminal write returned before notifying its owner");
        requireClosed(sockets[0]);
        wloopLeaveOperation(env->loop);
    }
    else
    {
        wioSetCallBackClose(io, closeAgain);
        wioClose(io);
    }
    requireClosed(sockets[0]);
    require(fcntl(other[0], F_GETFD) >= 0, "outer close closed the callback's new socket");
    if (terminal_write)
    {
        require(shutdown(other[1], SHUT_RD) == 0, "could not stop reads on the new peer");
        sbuf_t *buf = bufferpoolGetSmallBuffer(env->buffers);
        sbufAppendBytesInPlace(buf, "x", 1);
        require(wioWrite(callback_io, buf) == kWioWriteTerminal && ! wioExists(env->loop, other[0]),
                "a fatal write without a close callback did not report retirement");
        requireClosed(other[0]);
    }
    else
        wioClose(callback_io);
    close(sockets[1]);
    close(other[1]);
}

typedef struct close_batch_s
{
    wio_t *sockets[3];
    int    fds[3][2];
    bool   normal_ran;
    size_t notified;
} close_batch_t;

static void observeCloseBatch(wio_t *io)
{
    close_batch_t *batch = wioGetContext(io);
    require(! wloopCurrentThreadInNormalCallback(io->loop), "close retained the wake's normal authority");
    // The first close callback closes the third socket before the control event resumes.
    const size_t order[] = {0, 2, 1};
    require(batch->notified < ARRAY_SIZE(order), "duplicate close notification");
    const size_t index = order[batch->notified++];
    require(batch->sockets[index] == io, "close notifications lost request order");
    const int fd = batch->fds[index][0];
    require(wioIsClosed(io) && ! wioIsOpened(io) && wioGetFD(io) == fd && fcntl(fd, F_GETFD) >= 0 &&
                io->loop->ios.ptr[fd] == io && wioGet(io->loop, fd) == NULL,
            "notification lost its terminal descriptor or allowed reuse");
    if (index == 0)
    {
        require(wioClose(io) == 0 && wioCloseWithError(io, EPIPE) == 0, "nested close failed");
        wioReleaseNoClose(io);
        require(io->loop->ios.ptr[fd] == io, "release without close stole the notifying socket");
        wioSetContext(io, io);
        wioSetCallBackClose(io, closeAgain);
        require(wioGetContext(io) == batch && wioGetCallBackClose(io) == NULL,
                "a terminal socket acquired new userdata or a replacement callback");
        require(wioAdd(io, NULL, WW_READ) != 0 && wioRead(io) != 0 && wioAccept(io) != 0 && wioConnect(io) != 0,
                "terminal socket accepted new watcher work");
        sbuf_t *buf = bufferpoolGetSmallBuffer(io->loop->bufpool);
        sbufAppendBytesInPlace(buf, "late", 4);
        require(wioWrite(io, buf) < 0 && wioGetError(io) == ECONNRESET, "late operation replaced the terminal error");
        wioSetReadTimeout(io, 1000);
        require(io->read_timer == NULL && ! io->active, "late operation rearmed a terminal socket");
        wioClose(batch->sockets[2]);
        require(batch->notified == 2, "nested close did not notify immediately");
        requireClosed(batch->fds[2][0]);
    }
    require(wioGetFD(io) == fd && fcntl(fd, F_GETFD) >= 0, "nested close invalidated a notifying WIO");
}

static void requestCloseBatch(wevent_t *event)
{
    close_batch_t *batch = weventGetUserdata(event);
    require(! wloopCurrentThreadInNormalCallback(event->loop), "control callback inherited normal authority");
    require(wioCloseWithError(batch->sockets[0], ECONNRESET) == 0 && batch->notified == 2,
            "control event did not observe both nested notifications");
    requireClosed(batch->fds[0][0]);
    wioClose(batch->sockets[1]);
    require(batch->notified == 3, "second close did not notify immediately");
}

static void observeClosedBatch(wevent_t *event)
{
    close_batch_t *batch = weventGetUserdata(event);
    require(batch->notified == 3 && wloopCurrentThreadInNormalCallback(event->loop),
            "normal event ran before close notification or lost normal authority");
    for (size_t i = 0; i < ARRAY_SIZE(batch->fds); ++i)
        require(! wioExists(event->loop, batch->fds[i][0]), "normal event observed a retired socket");
    batch->normal_ran = true;
}

static void testCloseBatch(void)
{
    test_env_t env;
    setup(&env);
    require(wloopPrepareWakeup(env.loop), "close batch wake setup failed");
    const size_t  baseline = masterpoolGetCheckedOut(env.masters[3]);
    close_batch_t batch    = {0};
    for (size_t i = 0; i < ARRAY_SIZE(batch.sockets); ++i)
    {
        batch.sockets[i] = socketIO(&env, batch.fds[i]);
        wioSetContext(batch.sockets[i], &batch);
        wioSetCallBackClose(batch.sockets[i], observeCloseBatch);
    }
    wevent_t control = {.cb = requestCloseBatch, .userdata = &batch};
    wevent_t normal  = {.cb = observeClosedBatch, .userdata = &batch};
    require(wloopPostControlEvent(env.loop, &control) && wloopPostEvent(env.loop, &normal), "close batch post failed");
    require(wloopProcessEvents(env.loop, 0) >= 0 && batch.normal_ran && batch.notified == 3 &&
                masterpoolGetCheckedOut(env.masters[3]) == baseline,
            "cascaded close duplicated notification or leaked a WIO");
    for (size_t i = 0; i < ARRAY_SIZE(batch.sockets); ++i)
    {
        requireClosed(batch.fds[i][0]);
        close(batch.fds[i][1]);
    }
    teardown(&env);
}

typedef struct socket_callback_s
{
    wio_t *listener;
    int    error;
    wio_connect_failure_t connect_failure;
    int    entries;
    int    closes;
} socket_callback_t;

static void observeSocketClose(wio_t *io)
{
    socket_callback_t *state = wioGetContext(io);
    const int          fd    = wioGetFD(io);
    require(! wloopCurrentThreadInNormalCallback(io->loop) && wioIsClosed(io) && fd >= 0 &&
                io->loop->ios.ptr[fd] == io && fcntl(fd, F_GETFD) >= 0,
            "close retained normal authority or lost its descriptor");
    require(io->close_timer == NULL && wioGetWriteCharge(io) == 0, "close retained its timer or pending writes");
    state->error = wioGetError(io);
    state->connect_failure = wioGetConnectFailure(io);
    ++state->closes;
}

static void closeFromSocketCallback(wio_t *io)
{
    socket_callback_t *state = wioGetContext(io);
    require(wloopCurrentThreadInNormalCallback(io->loop) && state->entries++ == 0,
            "duplicate socket callback or missing loop authority");
    wloop_t  *loop = io->loop;
    const int fd   = wioGetFD(io);
    wioSetCallBackClose(io, observeSocketClose);
    wioClose(io);
    require(state->closes == 1 && ! wioExists(loop, fd) && wloopCurrentThreadInNormalCallback(loop),
            "close did not notify, release its slot and restore the interrupted callback");
    requireClosed(fd);
    if (state->listener != NULL)
        wioClose(state->listener);
}

static void testCloseFromAcceptAndConnect(void)
{
    test_env_t env;
    setup(&env);
    socket_callback_t accepting = {0};
    wio_t            *listener  = wloopCreateTcpServer(env.loop, "127.0.0.1", 0, closeFromSocketCallback);
    require(listener != NULL, "could not bind the accept batch listener");
    accepting.listener = listener;
    const int listener_fd = wioGetFD(listener);
    wioSetContext(listener, &accepting);
    wioSetCallBackClose(listener, observeSocketClose);
    struct sockaddr_in bound;
    socklen_t          len = sizeof(bound);
    require(getsockname(wioGetFD(listener), (struct sockaddr *) &bound, &len) == 0, "could not query the listener");
    int clients[2];
    for (size_t i = 0; i < ARRAY_SIZE(clients); ++i)
    {
        clients[i] = socket(AF_INET, SOCK_STREAM, 0);
        require(clients[i] >= 0 && connect(clients[i], (struct sockaddr *) &bound, len) == 0,
                "could not prepare an accept batch");
    }
    require(wloopProcessEvents(env.loop, 100) >= 0 && accepting.entries == 1 && accepting.closes == 2 &&
                ! wioExists(env.loop, listener_fd),
            "listener kept accepting after terminal close or lost a notification");
    for (size_t i = 0; i < ARRAY_SIZE(clients); ++i)
        close(clients[i]);

    // UDP connect sets the default peer without sending any traffic. Its
    // immediate success is dispatched from the normal wake.
    socket_callback_t connecting = {0};
    int               fd         = socket(AF_INET, SOCK_DGRAM, 0);
    wio_t            *io         = wioGet(env.loop, fd);
    require(io != NULL, "connect fixture socket setup failed");
    wioSetContext(io, &connecting);
    wioSetCallBackConnect(io, closeFromSocketCallback);
    wioSetPeerAddr(io, (struct sockaddr *) &bound, (int) len);
    require(wioConnect(io) == 0 && connecting.entries == 0 && wloopProcessEvents(env.loop, 100) >= 0 &&
                connecting.entries == 1 && connecting.closes == 1,
            "immediate connect did not notify its close owner inline");
    requireClosed(fd);
    teardown(&env);
}

static void testSocketTimerBoundaries(void)
{
    test_env_t env;
    setup(&env);
    for (unsigned mode = 0; mode < 5; ++mode)
    {
        int               fds[2];
        wio_t            *io    = socketIO(&env, fds);
        socket_callback_t state = {0};
        wioSetContext(io, &state);
        wioSetCallBackClose(io, observeSocketClose);
        wioSetReadTimeout(io, mode == 0 ? 1 : 10000);
        wiosSetWriteTimeout(io, mode == 1 ? 1 : 10000);
        wioSetKeepaliveTimeout(io, mode == 2 ? 1 : 10000);
        wioSetHeartBeat(io, mode == 3 ? 1 : 10000, closeFromSocketCallback);
        if (mode == 4)
        {
            // Use the real timeout callback without relying on an unreachable peer.
            io->connect_timer = wtimerAddDeadline(env.loop, wioConnectTimeout, 1);
            require(io->connect_timer != NULL, "connect deadline setup failed");
            io->connect_timer->privdata = io;
        }
        for (int attempt = 0; attempt < 8 && state.closes == 0; ++attempt)
            require(wloopProcessEvents(env.loop, 100) >= 0, "could not dispatch the socket deadline");
        require(state.closes == 1 && state.entries == (mode == 3) && wloopNTimers(env.loop) == 0,
                "socket deadline left a live timer or notified more than once");
        require(state.connect_failure == (mode == 4 ? kWioConnectTimedOut : kWioConnectFailureNone),
                "TCP connect timeout and unrelated terminal notifications were confused");
        if (mode != 3)
            require(state.error == ETIMEDOUT && ! wioExists(env.loop, fds[0]),
                    "socket timeout lost its terminal cause");
        requireClosed(fds[0]);
        close(fds[1]);
    }
    teardown(&env);
}

static void cancelSocketHandoff(wevent_t *event)
{
    wio_t *io = event->userdata;
    wioSetCallBackClose(io, NULL);
    wioDetach(io);
    require(! wioExists(event->loop, wioGetFD(io)) && wioCloseAsync(io) == -1,
            "detached socket retained a reservation or accepted an owner-loop close request");
    wioClose(io);
}

static void testCanceledSocketHandoff(void)
{
    test_env_t env;
    setup(&env);
    require(wloopPrepareWakeup(env.loop), "could not prepare handoff wake");
    const size_t      baseline = masterpoolGetCheckedOut(env.masters[3]);
    int               fds[2];
    wio_t            *io    = socketIO(&env, fds);
    socket_callback_t state = {0};
    wioSetContext(io, &state);
    wioSetCallBackClose(io, observeSocketClose);
    wevent_t event = {.cb = cancelSocketHandoff, .userdata = io};
    require(wloopPostEvent(env.loop, &event) && wloopProcessEvents(env.loop, 100) >= 0 && state.closes == 0 &&
                ! wioExists(env.loop, fds[0]) && masterpoolGetCheckedOut(env.masters[3]) == baseline,
            "canceled handoff notified the old owner or retained a WIO");
    requireClosed(fds[0]);
    close(fds[1]);
    teardown(&env);
}

static void replaceInWriteCallback(wio_t *io)
{
    wloop_t       *loop    = weventGetLoop(io);
    const int      fd      = wioGetFD(io);
    const uint32_t id      = wioGetID(io);
    const int      next_fd = *(const int *) wioGetContext(io);
    wioReleaseNoClose(io);
    require(dup2(next_fd, fd) == fd, "could not reuse descriptor in write callback");
    wio_t *next = wioGet(loop, fd);
    require(wioIsOpened(next) && wioGetID(next) != id, "write callback failed to install replacement");
}

static void testWriteCallbackResult(test_env_t *env)
{
    int    sockets[2], replacement[2];
    wio_t *io = socketIO(env, sockets);
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, replacement) == 0, "could not open replacement socket pair");

    sbuf_t *first = bufferpoolGetSmallBuffer(env->buffers);
    sbufAppendBytesInPlace(first, "a", 1);
    require(wWrite(env->loop, sockets[0], first, NULL) == io, "write failed to return the live socket");

    wioSetContext(io, &replacement[0]);
    sbuf_t *last = bufferpoolGetSmallBuffer(env->buffers);
    sbufAppendBytesInPlace(last, "b", 1);
    require(wWrite(env->loop, sockets[0], last, replaceInWriteCallback) == NULL,
            "write returned a socket retired or replaced by its callback");
    char bytes[2];
    require(recv(sockets[1], bytes, sizeof(bytes), MSG_WAITALL) == 2 && memcmp(bytes, "ab", 2) == 0,
            "peer did not receive both writes before retirement");

    wio_t *next = wioGet(env->loop, sockets[0]);
    require(next != NULL && wioIsOpened(next), "the retired writer closed its replacement");
    socket_callback_t writing = {0};
    wioSetContext(next, &writing);
    sbuf_t *final = bufferpoolGetSmallBuffer(env->buffers);
    sbufAppendBytesInPlace(final, "c", 1);
    require(wSend(env->loop, sockets[0], final, closeFromSocketCallback) == NULL && writing.entries == 1 &&
                writing.closes == 1,
            "send returned a WIO retired in its own successful write callback");
    requireClosed(sockets[0]);
    require(recv(replacement[1], bytes, sizeof(bytes), MSG_DONTWAIT) == 1 && bytes[0] == 'c',
            "write retirement lost or duplicated the replacement's byte");
    close(sockets[1]);
    close(replacement[0]);
    close(replacement[1]);
}

typedef struct pending_reuse_probe_s
{
    test_env_t  *env;
    unsigned int reads;
} pending_reuse_probe_t;

static void unexpectedPendingRead(wio_t *io)
{
    discard io;
    require(false, "a closed descriptor's stale event reached its callback");
}

static void readReusedDescriptor(wio_t *io, sbuf_t *buf)
{
    pending_reuse_probe_t *probe = weventGetUserdata(io);
    require(sbufGetLength(buf) == 1 && sbufReadUI8(buf) == 'r', "reused descriptor delivered the wrong payload");
    ++probe->reads;
    bufferpoolReuseBuffer(probe->env->buffers, buf);

    const size_t checked_out = masterpoolGetCheckedOut(probe->env->masters[3]);
    const int    fd          = wioGetFD(io);
    wloop_t     *loop        = io->loop;
    require(io->pending, "read callback had no pending reference");
    wioClose(io);
    require(! wioExists(loop, fd), "close from a read callback retained its descriptor slot");
    requireClosed(fd);
    require(masterpoolGetCheckedOut(probe->env->masters[3]) == checked_out,
            "read callback returned its WIO to the pool before dispatch finished");
}

#if WW_HAVE_SPLICE
static void refuseHighLevelAdoption(wevent_t *event)
{
    const int *sockets = event->userdata;
    wloop_t   *loop    = event->loop;
    fail_nonblocking_fd = sockets[0];
    require(wRead(loop, sockets[0], readReusedDescriptor) == NULL && fail_nonblocking_fd == -1,
            "read returned a socket after nonblocking setup failed");
    fail_nonblocking_fd = sockets[1];
    sbuf_t *buf         = bufferpoolGetSmallBuffer(wloopGetBufferPool(loop));
    sbufAppendBytesInPlace(buf, "w", 1);
    require(wWrite(loop, sockets[1], buf, unexpectedPendingRead) == NULL && fail_nonblocking_fd == -1,
            "write returned a socket after nonblocking setup failed");
    for (unsigned i = 0; i < 2; ++i)
    {
        require(! wioExists(loop, sockets[i]) && fcntl(sockets[i], F_GETFD) >= 0,
                "failed adoption installed a watcher or closed a caller-owned descriptor");
    }
}

static void testHighLevelAdoptionFailure(void)
{
    test_env_t env;
    setup(&env);
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "could not open adoption failure sockets");
    wevent_t event = {.cb = refuseHighLevelAdoption, .userdata = sockets};
    require(wloopPostEvent(env.loop, &event) && wloopProcessEvents(env.loop, 100) >= 0,
            "adoption failure wake did not run");
    teardown(&env);
    require(close(sockets[0]) == 0 && close(sockets[1]) == 0, "loop cleanup closed refused descriptors");
}
#endif

static void testPendingDescriptorReuse(void)
{
    test_env_t env;
    setup(&env);
    // Drive two loops on one test thread to force destination dispatch before
    // the source loop finishes its stale pending entry, without a timing race.
    wloop_t *destination = wloopCreate(WLOOP_FLAG_RUN_ONCE, env.buffers, 0);
    require(destination != NULL, "failed to create the destination loop");
    require(wloopPrepareWakeup(env.loop) && wloopPrepareWakeup(destination), "could not prepare both loop wakes");
    const size_t baseline = masterpoolGetCheckedOut(env.masters[3]);
    int          sockets[2], replacement[2];
    wio_t       *old = socketIO(&env, sockets);
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, replacement) == 0, "failed to prepare the replacement connection");
    require(wioAdd(old, unexpectedPendingRead, WW_READ) == 0, "failed to register the original descriptor");
    old->revents = WW_READ;
    EVENT_PENDING(old);
    EVENT_PENDING(old);
    require(old->refc == 2 && env.loop->npendings == 1, "duplicate readiness took a second pending reference");
    const uint32_t id = wioGetID(old);
    require(wioClose(old) == 0 && ! wioExists(env.loop, sockets[0]) && env.loop->npendings == 1 &&
                masterpoolGetCheckedOut(env.masters[3]) == baseline + 1,
            "closing a pending WIO lost its pending reference or retained its descriptor");
    require(dup2(replacement[0], sockets[0]) == sockets[0], "failed to force descriptor-number reuse");
    close(replacement[0]);

    wio_t *fresh = wioGet(env.loop, sockets[0]);
    require(fresh != NULL && wioIsOpened(fresh) && wioGetID(fresh) != id && fresh->refc == 1 && ! fresh->pending,
            "descriptor reuse inherited the old WIO's pending entry");
    require(masterpoolGetCheckedOut(env.masters[3]) == baseline + 2,
            "replacement reused the allocation held by the original pending list");
    wioDetach(fresh);
    wioAttach(destination, fresh);
    pending_reuse_probe_t probe = {.env = &env};
    weventSetUserData(fresh, &probe);
    wioSetCallBackRead(fresh, readReusedDescriptor);
    require(wioRead(fresh) == 0 && send(replacement[1], "r", 1, 0) == 1,
            "failed to make the transferred connection readable");
    require(wloopProcessEvents(destination, 0) >= 0 && probe.reads == 1 && destination->npendings == 0,
            "the transferred connection was stranded by stale pending membership");
    require(! wioExists(destination, sockets[0]), "callback-closed WIO remained in the destination table");
    require(env.loop->npendings == 1 && masterpoolGetCheckedOut(env.masters[3]) == baseline + 1,
            "destination dispatch altered the source's pending reference");
    require(wloopProcessEvents(env.loop, 0) >= 0 && env.loop->npendings == 0,
            "source loop did not settle the old pending entry");
    require(masterpoolGetCheckedOut(env.masters[3]) == baseline, "pending dispatch leaked or recycled a WIO twice");

    close(sockets[1]);
    close(replacement[1]);
    wloopDestroy(&destination);
    teardown(&env);
}

typedef struct connect_reuse_s
{
    test_env_t *env;
    int         replacement_fd;
    unsigned    writes;
    uint32_t    replacement_id;
} connect_reuse_t;

static void unexpectedConnect(wio_t *io)
{
    discard io;
    require(false, "retired connect completion reached a closed socket or its replacement");
}

static void testConnectRefusal(void)
{
    test_env_t env;
    setup(&env);
    enum
    {
        kImmediate,
        kPending,
        kCanceled,
        kDeadline
    };
    for (unsigned mode = kImmediate; mode <= kDeadline; ++mode)
    {
        // A bound, non-listening Unix socket refuses synchronously. A
        // reserved loopback port exercises nonblocking completion via SO_ERROR.
        sockaddr_u peer = {0};
        if (mode == kImmediate)
        {
            peer.sa.sa_family = AF_UNIX;
            const pid_t pid   = getpid();
            memcpy(&peer.sa.sa_data[1], &pid, sizeof(pid));
        }
        else
        {
            peer.sin.sin_family      = AF_INET;
            peer.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }
        socklen_t len      = sockaddrLen(&peer);
        const int reserved = socket(peer.sa.sa_family, SOCK_STREAM, 0);
        require(reserved >= 0 && bind(reserved, &peer.sa, len) == 0 && getsockname(reserved, &peer.sa, &len) == 0,
                "could not reserve the refused endpoint");
        const int fd = socket(peer.sa.sa_family, SOCK_STREAM, 0);
        wio_t    *io = wioGet(env.loop, fd);
        require(io && wioGetConnectFailure(io) == kWioConnectFailureNone, "fresh WIO inherited a dial failure");
        socket_callback_t state = {0};
        wioSetContext(io, &state);
        wioSetPeerAddr(io, &peer.sa, (int) len);
        wioSetCallBackConnect(io, unexpectedConnect);
        wioSetCallBackClose(io, observeSocketClose);
        const int result = wioConnect(io);
        if (mode == kImmediate)
            require(result < 0 && state.closes == 1, "immediate refusal did not close inline");
        else
        {
            require(result == 0 && ! state.closes && io->connecting, "expected a pending TCP dial");
            sbuf_t *buf = bufferpoolGetSmallBuffer(env.buffers);
            sbufAppendBytesInPlace(buf, "x", 1);
            require(wioTryWriteTcp(io, buf) == 0, "output bypassed the pending dial");
            // The same native error on an explicit close proves nothing about the dial.
            if (mode == kCanceled)
                wioCloseWithError(io, ECONNREFUSED);
            // Make the actual dial deadline due before dispatching readiness.
            else if (mode == kDeadline)
                wtimerTestMakePendingOneShot(io->connect_timer);
            for (int i = 0; i < 8 && ! state.closes; ++i)
                require(wloopProcessEvents(env.loop, 100) >= 0, "failed to dispatch pending refusal");
        }
        require(state.closes == 1 && ! wioExists(env.loop, fd) && ! wloopNTimers(env.loop),
                "failed TCP dial leaked a descriptor, timer or terminal callback");
        if (mode == kDeadline)
            require(state.error == ETIMEDOUT && state.connect_failure == kWioConnectTimedOut,
                    "readiness overrode the expired dial deadline");
        else
            require(state.error == ECONNREFUSED &&
                        state.connect_failure == (mode == kCanceled ? kWioConnectFailureNone : kWioConnectFailed),
                    "lost the native refusal or misclassified cancellation");
        close(reserved);
    }
    teardown(&env);
}

static void replaceDuringConnectFlush(wio_t *io)
{
    connect_reuse_t *probe       = wioGetContext(io);
    wloop_t         *loop        = io->loop;
    const int        fd          = wioGetFD(io);
    const uint32_t   id          = wioGetID(io);
    const size_t     checked_out = masterpoolGetCheckedOut(probe->env->masters[3]);
    require(++probe->writes == 1 && ! io->pending && wioIsConnected(io),
            "expected one write from an immediate connect outside the pending list");
    require(wioCloseAsync(io) == 0, "could not queue a close for the old generation");
    wioClose(io);
    require(! wioExists(loop, fd) && masterpoolGetCheckedOut(probe->env->masters[3]) == checked_out,
            "connect flush lost its allocation or kept the descriptor reserved");
    requireClosed(fd);
    require(dup2(probe->replacement_fd, fd) == fd, "could not reuse the descriptor during connect completion");
    wio_t *replacement = wioGet(loop, fd);
    require(replacement != NULL && wioGetID(replacement) != id &&
                masterpoolGetCheckedOut(probe->env->masters[3]) == checked_out + 1,
            "connect flush reused its own active allocation");
    probe->replacement_id = wioGetID(replacement);
    wioSetCallBackConnect(replacement, unexpectedConnect);
}

static void testImmediateConnectFlushReuse(void)
{
    test_env_t env;
    setup(&env);
    require(wloopPrepareWakeup(env.loop), "could not prepare the immediate connect wake");
    const size_t baseline = masterpoolGetCheckedOut(env.masters[3]);

    // A Linux abstract stream socket connects immediately without a TCP handshake or a filesystem path.
    sockaddr_u address   = {0};
    address.sa.sa_family = AF_UNIX;
    const pid_t pid      = getpid();
    memcpy(&address.sa.sa_data[1], &pid, sizeof(pid));
    const socklen_t len      = sockaddrLen(&address);
    const int       listener = socket(AF_UNIX, SOCK_STREAM, 0);
    require(listener >= 0 && bind(listener, &address.sa, len) == 0 && listen(listener, 1) == 0,
            "could not prepare an immediate stream connection");
    int replacement[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, replacement) == 0, "could not create the replacement connection");
    connect_reuse_t probe = {.env = &env, .replacement_fd = replacement[0]};
    const int       fd    = socket(AF_UNIX, SOCK_STREAM, 0);
    wio_t          *io    = wioGet(env.loop, fd);
    require(io != NULL, "could not adopt the immediate connection");
    wioSetPeerAddr(io, &address.sa, (int) len);
    wioSetContext(io, &probe);
    wioSetCallBackWrite(io, replaceDuringConnectFlush);
    wioSetCallBackConnect(io, unexpectedConnect);
    require(wioConnect(io) == 0 && io->connecting && io->events == 0 && ! io->pending,
            "stream connection did not take the immediate success path");
    const int peer = accept(listener, NULL, NULL);
    require(peer >= 0, "could not accept the immediate connection");
    sbuf_t *buf = bufferpoolGetSmallBuffer(env.buffers);
    sbufAppendBytesInPlace(buf, "x", 1);
    require(wioWrite(io, buf) == 0 && probe.writes == 0, "write bypassed connect completion");
    require(wloopProcessEvents(env.loop, 100) >= 0 && probe.writes == 1 &&
                masterpoolGetCheckedOut(env.masters[3]) == baseline + 1,
            "connect completion lost its write or retained the old allocation");
    char byte;
    require(recv(peer, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'x', "connect flush lost the original byte");
    require(wloopProcessEvents(env.loop, 100) >= 0 && event_queue_empty(&env.loop->control_events) &&
                wioExists(env.loop, fd) && wioGetID(env.loop->ios.ptr[fd]) == probe.replacement_id &&
                ! wioIsConnected(env.loop->ios.ptr[fd]),
            "a stale request reached the replacement");
    wClose(env.loop, fd);
    close(peer);
    close(listener);
    close(replacement[0]);
    close(replacement[1]);
    teardown(&env);
}

static void testDeferredSocketOperations(void)
{
    test_env_t env;
    setup(&env);
    wloop_t  *destination = wloopCreate(WLOOP_FLAG_RUN_ONCE, env.buffers, 0);
    const int fd          = socket(AF_INET, SOCK_DGRAM, 0);
    require(fd >= 0, "failed to create a datagram socket for immediate connect");
    wio_t             *io   = wioGet(env.loop, fd);
    require(destination != NULL && io != NULL, "could not prepare deferred socket operations");
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    wioSetPeerAddr(io, (struct sockaddr *) &peer, sizeof(peer));
    // UDP connect only sets the peer. No listener or packet traffic is required.
    require(wioConnect(io) == 0 && wioCloseAsync(io) == 0, "failed to queue socket operations on the source loop");
    wioDetach(io);
    wioAttach(destination, io);
    require(wloopRun(env.loop) >= 0 && wioExists(destination, fd) && ! wioIsConnected(io) && ! wioExists(env.loop, fd),
            "a deferred source-loop operation followed the socket through handoff");

    require(wioConnect(io) == 0 && wloopRun(destination) >= 0 && wioIsConnected(io),
            "the owning loop failed to deliver a live socket's immediate connect");
    int replacement[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, replacement) == 0, "failed to create replacement socket pair");
    require(wioConnect(io) == 0 && wioCloseAsync(io) == 0, "failed to queue socket operations before retirement");
    const uint32_t old_id = wioGetID(io);
    wioClose(io);
    require(dup2(replacement[0], fd) == fd, "failed to reuse the retired socket's descriptor");
    close(replacement[0]);
    wio_t *fresh = wioGet(destination, fd);
    require(fresh != NULL && wioGetID(fresh) != old_id, "replacement socket retained the retired generation");
    require(wloopRun(destination) >= 0 && wioExists(destination, fd) && ! wioIsConnected(fresh),
            "a replacement socket received its predecessor's deferred operation");

    require(wioCloseAsync(fresh) == 0 && wloopRequestQuiesce(destination), "failed to request close and quiescence");
    wloopQuiesceNormalWork(destination);
    requireClosed(fd);
    close(replacement[1]);
    wloopDestroy(&destination);
    teardown(&env);
}

static void testPendingDetachRejected(void)
{
    pid_t child = fork();
    require(child >= 0, "failed to fork pending-detach test");
    if (child == 0)
    {
        test_env_t env;
        setup(&env);
        int    sockets[2];
        wio_t *io = socketIO(&env, sockets);
        require(wioAdd(io, unexpectedPendingRead, WW_READ) == 0, "failed to register pending-detach descriptor");
        EVENT_PENDING(io);
        require(wioReadStop(io) == 0, "failed to stop pending-detach read interest");
        wioDetach(io);
        _Exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
            "pending detach was not rejected before handoff");
}

static void testInvalidReferences(void)
{
    enum
    {
        kOverflow,
        kUnderflow,
        kExtraReference,
        kDuplicateDetach,
        kDetachWithCloseCallback,
        kDetachWithEOFCallback,
        kRegisterWhileDetached
    };
    for (unsigned mode = kOverflow; mode <= kRegisterWhileDetached; ++mode)
    {
        pid_t child = fork();
        require(child >= 0, "failed to fork WIO lifetime test");
        if (child == 0)
        {
            test_env_t env;
            setup(&env);
            int    sockets[2];
            wio_t *io = socketIO(&env, sockets);
            switch (mode)
            {
            case kOverflow:
                io->refc = UINT32_MAX;
                wioRef(io);
                break;
            case kUnderflow:
                io->refc = 0;
                wioUnref(io);
                break;
            case kExtraReference:
                wioRef(io);
                wioDetach(io);
                break;
            case kDuplicateDetach:
                wioDetach(io);
                wioDetach(io);
                break;
            case kDetachWithCloseCallback:
                wioSetCallBackClose(io, observeSocketClose);
                wioDetach(io);
                break;
            case kDetachWithEOFCallback:
                wioSetCallBackReadEOF(io, observeSocketClose);
                wioDetach(io);
                break;
            case kRegisterWhileDetached:
                wioDetach(io);
                wioSetCallBackClose(io, observeSocketClose);
                break;
            }
            _Exit(0);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                "invalid WIO reference or handoff was not rejected");
    }
}

static void testDetachedAccess(void)
{
    test_env_t env;
    setup(&env);
    int    sockets[2];
    wio_t *io = socketIO(&env, sockets);
    wioDetach(io);
    require(wioGetFD(io) == sockets[0] && ! wioExists(env.loop, sockets[0]), "invalid detached fixture");

    // Fork after the valid handoff so setup failures cannot satisfy the rejection check.
#define REQUIRE_DETACHED_REJECTION(call, expect_assertion)                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        pid_t child = fork();                                                                                          \
        require(child >= 0, "could not fork detached access test");                                                    \
        if (child == 0)                                                                                                \
        {                                                                                                              \
            discard(call);                                                                                             \
            _Exit(0);                                                                                                  \
        }                                                                                                              \
        int status;                                                                                                    \
        require(waitpid(child, &status, 0) == child, "could not wait for detached access test");                       \
        require((expect_assertion) ? WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT                                \
                                   : WIFEXITED(status) && WEXITSTATUS(status) == 1,                                    \
                "wrong result for detached " #call);                                                                   \
    } while (0)

    REQUIRE_DETACHED_REJECTION(wioSetCallBackClose(io, NULL), false);
    REQUIRE_DETACHED_REJECTION(wioSetCallBackReadEOF(io, NULL), false);
    REQUIRE_DETACHED_REJECTION(wioSetCallBackWrite(io, closeFromSocketCallback), false);
    REQUIRE_DETACHED_REJECTION(wioSetType(io, WIO_TYPE_TCP), false);
    REQUIRE_DETACHED_REJECTION(weventSetID(io, 42), false);
    REQUIRE_DETACHED_REJECTION(weventSetPriority(io, WEVENT_HIGH_PRIORITY), false);
    REQUIRE_DETACHED_REJECTION(weventSetUserData(io, &env), false);
    REQUIRE_DETACHED_REJECTION(weventSetCallBack(io, NULL), false);
    REQUIRE_DETACHED_REJECTION(wioGetPeerAddrU(io), false);
    REQUIRE_DETACHED_REJECTION(wioGetContext(io), false);
    REQUIRE_DETACHED_REJECTION(weventGetLoop(io), false);
    REQUIRE_DETACHED_REJECTION(weventGetCallBack(io), false);
    REQUIRE_DETACHED_REJECTION(wioGetCallBackRead(io), false);
    REQUIRE_DETACHED_REJECTION(wioGetLastReadTime(io), false);
    REQUIRE_DETACHED_REJECTION(wioSetReadTimeout(io, 1000), false);
    REQUIRE_DETACHED_REJECTION(wioReadStop(io), false);
    REQUIRE_DETACHED_REJECTION(wioRead(io), false);
    REQUIRE_DETACHED_REJECTION(wioWrite(io, bufferpoolGetSmallBuffer(env.buffers)), false);
    REQUIRE_DETACHED_REJECTION(wioCloseAfterDrain(io), false);
    REQUIRE_DETACHED_REJECTION(wioCloseWithError(io, EPIPE), false);
    REQUIRE_DETACHED_REJECTION(wioReleaseNoClose(io), false);
#ifndef NDEBUG
    REQUIRE_DETACHED_REJECTION(wioGetError(io), true);
    REQUIRE_DETACHED_REJECTION(weventGetPriority(io), true);
#endif
#undef REQUIRE_DETACHED_REJECTION

    wioClose(io);
    requireClosed(sockets[0]);
    close(sockets[1]);
    teardown(&env);
}

static void testTimedSocketHandoff(void)
{
    test_env_t env;
    setup(&env);
    int    sockets[2];
    wio_t *io = socketIO(&env, sockets);
    wioSetReadTimeout(io, 60000);
    require(io->read_timer != NULL && io->read_timer->loop == env.loop, "read timeout was not armed on the source");

    pid_t child = fork();
    require(child >= 0, "failed to fork timed handoff test");
    if (child == 0)
    {
        wioDetach(io);
        _Exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
            "a socket with a live source-loop timeout was allowed to detach");

    wioSetReadTimeout(io, 0);
    wloop_t *destination = wloopCreate(WLOOP_FLAG_RUN_ONCE, env.buffers, 0);
    wioDetach(io);
    wioAttach(destination, io);
    socket_callback_t state = {0};
    wioSetContext(io, &state);
    wioSetCallBackClose(io, observeSocketClose);
    wioSetReadTimeout(io, 60000);
    require(io->read_timer != NULL && io->read_timer->loop == destination, "read timeout did not move with rearming");
    wloopDestroy(&destination);
    require(state.closes == 1, "destination close owner was not notified exactly once");
    close(sockets[1]);
    teardown(&env);
}

static void testPipeDescriptorZero(void)
{
#if WW_HAVE_SPLICE
    pid_t child = fork();
    require(child >= 0, "failed to fork descriptor-zero test");
    if (child == 0)
    {
        test_env_t env;
        setup(&env);
        int    sockets[2];
        wio_t *io = socketIO(&env, sockets);
        sbufSplicePoolDestroy();
        const uint32_t pipe_size = (uint32_t) sysconf(_SC_PAGESIZE);
        require(sbufSplicePoolInitialize(SPLICE_PAYLOAD_LIMIT, pipe_size, 1, 64),
                "pipe inventory initialization failed with descriptor zero");
        close(STDIN_FILENO);
        sbuf_t *pipe_buf = sbufSplicePoolGet(64);
        require(pipe_buf != NULL && sbufSpliceMetadata(pipe_buf).pipefd[0] == STDIN_FILENO,
                "pipe initializer failed with descriptor zero");
        wioClose(io);
        sbufDestroySplice(pipe_buf);
        require(fcntl(STDIN_FILENO, F_GETFD) >= 0, "return closed inventory descriptor zero");
        sbufSplicePoolDestroy();
        requireClosed(STDIN_FILENO);
        close(sockets[1]);
        teardown(&env);
        _Exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "descriptor-zero test failed");
#endif
}

#if WW_HAVE_SPLICE
static void testPipeCapacityLazyCreation(void)
{
    const struct
    {
        int          initial, query_error, growth_error;
        unsigned int expected_growth;
        bool         accepted;
    } cases[] = {
        {65536, 0, 0, 1, true},
        {1024 * 1024, 0, 0, 0, true},
        {65536, 0, EPERM, 1, false},
        {65536, 0, ENOMEM, 1, false},
        {65536, 0, EINVAL, 1, false},
        {65536, EINVAL, 0, 0, false},
    };
    const uint32_t required_capacity = 512U * 1024U;
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        mock_pipe_capacity      = true;
        pipe_capacity           = cases[i].initial;
        pipe_query_error        = cases[i].query_error;
        pipe_growth_error       = cases[i].growth_error;
        pipe_query_calls        = 0;
        pipe_growth_calls       = 0;
        pipe_requested_capacity = 0;
        require(sbufSplicePoolInitialize(UINT64_C(4) * 1024U * 1024U, required_capacity, 1, 64),
                "lazy pipe inventory configuration failed");
        require(pipe_query_calls == 0 && pipe_growth_calls == 0 && sbufSplicePoolCount() == 0,
                "inventory configuration created pipes before demand");
        sbuf_t *buf = sbufSplicePoolGet(64);
        require(pipe_query_calls == 1 && pipe_growth_calls == cases[i].expected_growth,
                "lazy pipe capacity query or growth had the wrong call count");
        require(! cases[i].expected_growth || pipe_requested_capacity == (int) required_capacity,
                "lazy pipe growth used the wrong requested size");
        require((buf != NULL) == cases[i].accepted, "checkout did not reflect the successfully initialized inventory");
        const splice_buffer_metadata_t metadata =
            buf != NULL ? sbufSpliceMetadata(buf) : (splice_buffer_metadata_t) {0};
        if (cases[i].accepted)
        {
            require(sbufSplicePoolCapacity() == metadata.pipe_capacity && metadata.pipe_capacity >= required_capacity,
                    "runtime inventory did not account actual full pipe capacity");
            char byte = 0;
            require(write(metadata.pipefd[1], "x", 1) == 1 && read(metadata.pipefd[0], &byte, 1) == 1 && byte == 'x',
                    "startup capacity negotiation left an unusable pipe");
        }
        if (buf != NULL)
            sbufDestroySplice(buf);
        sbufSplicePoolDestroy();
        if (cases[i].accepted)
        {
            requireClosed(metadata.pipefd[0]);
            requireClosed(metadata.pipefd[1]);
        }
    }
    mock_pipe_capacity = false;
    pipe_query_error = pipe_growth_error = 0;

    fail_pipe = true;
    require(sbufSplicePoolInitialize(required_capacity, required_capacity, 1, 64) && fail_pipe,
            "inventory configuration attempted pipe creation");
    require(sbufSplicePoolGet(64) == NULL && ! fail_pipe && sbufSplicePoolCount() == 0,
            "lazy pipe creation failure did not leave an empty inventory");
    sbufSplicePoolDestroy();
}

static void testSpliceReuseValidation(void)
{
    test_env_t env;
    setup(&env);
    for (unsigned int length = 0; length <= 4; length += 4)
    {
        sbuf_t *buf = bufferpoolGetSpliceBuffer(env.buffers);
        require(buf != NULL, "could not check out recycle-check pipe");
        if (length != 0)
        {
            require(write(sbufSpliceMetadata(buf).pipefd[1], "data", length) == (ssize_t) length,
                    "could not fill recycle-check pipe");
            buf->capacity = (uint32_t) buf->initial_headroom + length;
            sbufSetLength(buf, length);
        }
        splice_reuse_checks = 0;
        bufferpoolReuseBuffer(env.buffers, buf);
#if BUFFER_POOL_DEBUG == 1
        require(splice_reuse_checks == 1, "pool debugging did not verify kernel emptiness");
#else
        require(splice_reuse_checks == 0, "pool return checked kernel emptiness with pool debugging disabled");
#endif
        buf = bufferpoolGetSpliceBuffer(env.buffers);
        require(sbufSpliceIsReusable(buf), "pool return failed to discard the private body");
        bufferpoolReuseBuffer(env.buffers, buf);
    }
    teardown(&env);
}

static void testPipeInventoryReuse(void)
{
    test_env_t env;
    setupWithBufferSize(&env, LARGE_BUFFER_SIZE_RAM_HIGH);
    require(sbufSplicePoolCount() == 0, "WIO setup created pipes before demand");
    sbuf_t *buf = bufferpoolGetSpliceBuffer(env.buffers);
    require(buf != NULL, "could not lease an initialized inventory pipe");
    const unsigned int             initial_creates = pipe_calls;
    const unsigned int             initial_queries = pipe_query_calls;
    const unsigned int             initial_growth  = pipe_growth_calls;
    const splice_buffer_metadata_t initial         = sbufSpliceMetadata(buf);
    for (unsigned int i = 0; i < 10; ++i)
    {
        sbuf_t *previous = buf;
        bufferpoolReuseBuffer(env.buffers, buf);
        buf = bufferpoolGetSpliceBuffer(env.buffers);
        require(buf == previous, "inventory fixture did not reuse its pooled wrapper");
        const splice_buffer_metadata_t metadata = sbufSpliceMetadata(buf);
        require(metadata.pipefd[0] == initial.pipefd[0] && metadata.pipefd[1] == initial.pipefd[1] &&
                    metadata.pipe_capacity == initial.pipe_capacity,
                "immediate reuse lost the available inventory pipe");
    }
    require(write(initial.pipefd[1], "x", 1) == 1, "could not fill the inventory pipe");
    buf->len      = 1;
    buf->capacity = buf->initial_headroom + 1;
    sbuf_t *dest  = bufferpoolGetSmallBuffer(env.buffers);
    sbufSpliceReadToBuffer(buf, dest, 1);
    require(sbufGetLength(dest) == 1 && memoryEqual(sbufGetRawPtr(dest), "x", 1),
            "repeated lease disturbed pipe payload");
    bufferpoolReuseBuffer(env.buffers, dest);
    bufferpoolReuseBuffer(env.buffers, buf);
    require(pipe_calls == initial_creates && pipe_query_calls == initial_queries && pipe_growth_calls == initial_growth,
            "repeated reuse created, queried, or resized a pipe");
    teardown(&env);
    requireClosed(initial.pipefd[0]);
    requireClosed(initial.pipefd[1]);
}

typedef enum splice_case_e
{
    kSpliceConvertPipe,
    kSplicePartialPipe,
    kSpliceRetainPipe,
    kSpliceRetainPartial,
    kSpliceCloseBeforeRecycle,
    kSpliceCloseAfterRecycle,
    kSpliceForwardWrite,
    kSpliceDisabled,
    kSplicePipeFallback,
    kSpliceDroppedPayload,
    kSpliceDirectRecycleEmpty,
    kSpliceRecycleUnused,
    kSpliceSmallDestination,
    kSplicePartialRange,
    kSplicePartialCapacity,
    kSpliceResidualPipe,
    kSpliceShortPipe,
    kSpliceShortPartial,
    kSpliceEOFPipe,
    kSpliceEOFPartial,
    kSpliceFailedRead,
    kSpliceFailedPartial,
    kSpliceInvalidFlags,
    kSpliceWriteRawIP,
    kSpliceWriteError,
    kSpliceWriteCloseQueue,
    kSpliceWriteClosed
} splice_case_t;

typedef struct splice_probe_s
{
    test_env_t   *env;
    splice_case_t kind;
    uint8_t       data[LARGE_BUFFER_SIZE_RAM_HIGH + 17];
    uint32_t      length;
    uint32_t      received;
    unsigned int  calls;
    unsigned int  closes;
    int           close_error;
    sbuf_t       *held;
    wio_t        *destination;
} splice_probe_t;

static void spliceClosed(wio_t *io)
{
    splice_probe_t *probe = weventGetUserdata(io);
    ++probe->closes;
    probe->close_error = wioGetError(io);
    if (probe->close_error == ECONNRESET)
        require(! wioHasReadEOF(io) && ! wioHasPeerWriteShutdown(io),
                "read reset was reported as confirmed peer shutdown");
    if (probe->kind == kSpliceWriteClosed)
    {
        require(wioWrite(io, probe->held) < 0, "a terminal socket accepted a splice write");
        probe->held = NULL;
    }
}

static void requireSplicePayload(splice_probe_t *probe, sbuf_t *buf, uint32_t body_bytes, bool appended)
{
    const uint32_t prefix = appended ? 6 : 4;
    require(sbufGetLength(buf) == body_bytes + prefix && buf->flags == 0,
            "splice conversion returned invalid length or flags");
    require(memoryEqual(sbufGetRawPtr(buf), appended ? ">>HEAD" : "HEAD", prefix) &&
                memoryEqual(sbufGetMutablePtr(buf) + prefix, probe->data + probe->received, body_bytes),
            "splice conversion lost prefix bytes or changed payload order");
    require(sbufGetHeadroom(buf) == (appended ? 64 : 60) && sbufGetInitialHeadroom(buf) == 64,
            "splice conversion changed the expected padding layout");
}

static void spliceRead(wio_t *io, sbuf_t *buf)
{
    splice_probe_t *probe = weventGetUserdata(io);
    buffer_pool_t  *pool  = probe->env->buffers;
    const size_t    count = sbufGetLength(buf);
    ++probe->calls;
    if (probe->kind == kSpliceDisabled || (probe->kind == kSplicePipeFallback && probe->calls == 1))
    {
        require(buf->flags == 0 && sbufGetTotalCapacityNoPadding(buf) == bufferpoolGetLargeBufferSize(pool) &&
                    sbufGetHeadroom(buf) >= bufferpoolGetLargeBufferPadding(pool) &&
                    count <= bufferpoolGetLargeBufferSize(pool) && count <= probe->length - probe->received &&
                    memoryEqual(sbufGetRawPtr(buf), probe->data + probe->received, count),
                "ordinary read did not deliver the expected bytes or reserved headroom");
        probe->received += count;
        bufferpoolReuseBuffer(pool, buf);
        return;
    }

    const uint32_t limit = bufferpoolGetSplicePayloadLimit(pool);
    require(count <= min(probe->length - probe->received, limit) && count > 0,
            "splice delivery exceeded available bytes or its read cap");
    require(sbufIsSplice(buf) && sbufGetHeadroom(buf) == 64 && buf->capacity == 64 + count,
            "splice dispatch supplied an invalid pipe-backed wrapper");
    const splice_buffer_metadata_t metadata  = sbufSpliceMetadata(buf);
    int                            available = -1;
    require(ioctl(metadata.pipefd[0], FIONREAD, &available) == 0 && available == (int) count,
            "delivered length did not match actual private-pipe bytes");
    const int source_fd = wioGetFD(io);

    switch (probe->kind)
    {
    case kSpliceDroppedPayload: {
        sbufShiftLeft(buf, 4);
        sbufWrite(buf, "HEAD", 4);
        bufferpoolReuseBuffer(pool, buf);
        sbuf_t *reused = bufferpoolGetSpliceBuffer(pool);
        require(reused == buf && sbufSpliceIsReusable(reused) &&
                    sbufSpliceMetadata(reused).pipefd[0] == metadata.pipefd[0] &&
                    sbufSpliceMetadata(reused).pipefd[1] == metadata.pipefd[1],
                "direct pool return did not discard and retain its private pipe");
        bufferpoolReuseBuffer(pool, reused);
        probe->received += count;
        return;
    }
    case kSpliceDirectRecycleEmpty: {
        sbuf_t *dest = bufferpoolGetLargeBuffer(pool);
        sbufSpliceReadToBuffer(buf, dest, count);
        bufferpoolReuseBuffer(pool, dest);
        bufferpoolReuseBuffer(pool, buf);
        probe->received += count;
        return;
    }
    case kSpliceRecycleUnused:
        bufferpoolReuseBuffer(pool, bufferpoolGetSpliceBuffer(pool));
        bufferpoolReuseBuffer(pool, sbufSpliceMaterializeToBuffer(buf, bufferpoolGetLargeBuffer(pool), pool));
        probe->received += count;
        return;
    case kSpliceSmallDestination:
        sbufSpliceMaterializeToBuffer(buf, sbufCreateWithPadding(0, 64), pool);
        break;
    case kSplicePartialRange:
        sbufSpliceReadToBuffer(buf, bufferpoolGetLargeBuffer(pool), count + 1);
        break;
    case kSplicePartialCapacity: {
        sbuf_t *dest = bufferpoolGetLargeBuffer(pool);
        sbufSetLength(dest, sbufGetWritableCapacity(dest));
        sbufSpliceReadToBuffer(buf, dest, 1);
        break;
    }
    case kSpliceResidualPipe:
        buf->len = 0;
        bufferpoolReuseBuffer(pool, buf);
        break;
    case kSpliceShortPipe:
    case kSpliceShortPartial:
    case kSpliceEOFPipe:
    case kSpliceEOFPartial:
        if (probe->kind == kSpliceEOFPipe || probe->kind == kSpliceEOFPartial)
        {
            splice_buffer_metadata_t closed_writer = metadata;
            require(close(closed_writer.pipefd[1]) == 0, "failed to close pipe writer for EOF fixture");
            closed_writer.pipefd[1] = -1;
            sbufSpliceSetMetadata(buf, closed_writer);
        }
        ++buf->capacity;
        sbufSetLength(buf, count + 1);
        if (probe->kind == kSpliceShortPartial || probe->kind == kSpliceEOFPartial)
            sbufSpliceReadToBuffer(buf, bufferpoolGetLargeBuffer(pool), count + 1);
        else
            sbufSpliceMaterializeToBuffer(buf, bufferpoolGetLargeBuffer(pool), pool);
        break;
    case kSpliceFailedRead:
        pipe_read_fd    = metadata.pipefd[0];
        pipe_read_error = EAGAIN;
        sbufSpliceMaterializeToBuffer(buf, bufferpoolGetLargeBuffer(pool), pool);
        break;
    case kSpliceFailedPartial:
        pipe_read_fd          = metadata.pipefd[0];
        pipe_read_error       = EIO;
        pipe_read_limit       = 2;
        pipe_read_calls       = 0;
        pipe_read_error_after = 1;
        sbufSpliceReadToBuffer(buf, bufferpoolGetLargeBuffer(pool), count);
        break;
    case kSpliceInvalidFlags:
        buf->flags &= (uint16_t) ~kSbufFlagSplice;
        sbufSpliceReadToBuffer(buf, bufferpoolGetLargeBuffer(pool), 1);
        break;
    case kSpliceWriteRawIP:
        io->io_type = WIO_TYPE_IP;
        wioWrite(io, buf);
        break;
    case kSpliceWriteError:
        sbufShiftLeft(buf, 4);
        sbufWrite(buf, "HEAD", 4);
        write_test_fd = source_fd;
        splice_error  = EPIPE;
        require(wioWrite(io, buf) == kWioWriteTerminal && probe->closes == 1 && probe->close_error == EPIPE,
                "partial splice failure did not report the terminal error inline");
        requireClosed(source_fd);
        probe->received += count;
        return;
    case kSpliceWriteCloseQueue:
        write_test_fd = source_fd;
        splice_error  = EAGAIN;
        require(wioWrite(io, buf) == 0, "failed to queue splice close fixture");
        wioClose(io);
        probe->received += count;
        return;
    case kSpliceWriteClosed:
        probe->held = buf;
        wioClose(io);
        require(probe->held == NULL, "close callback did not settle the refused splice write");
        probe->received += count;
        return;
    default:
        break;
    }
    require(probe->kind <= kSplicePipeFallback, "a splice failure case returned instead of aborting");
    sbufShiftLeft(buf, 4);
    sbufWrite(buf, "HEAD", 4);
    if (probe->kind == kSpliceRetainPipe || probe->kind == kSpliceRetainPartial)
    {
        if (probe->kind == kSpliceRetainPartial)
        {
            sbuf_t *dest = bufferpoolGetLargeBuffer(pool);
            sbufSpliceReadToBuffer(buf, dest, 6);
            require(sbufGetLength(dest) == 6 && memoryEqual(sbufGetRawPtr(dest), "HEAD", 4),
                    "deferred partial read lost its prefix");
            bufferpoolReuseBuffer(pool, dest);
        }
        probe->held = buf;
        probe->received += count;
        wioClose(io);
        require(probe->closes == 1, "source close missed its inline notification");
        requireClosed(source_fd);
        return;
    }
    if (probe->kind == kSpliceForwardWrite)
    {
        require(wioWrite(probe->destination, buf) == (int) count + 4, "forwarded pipe-backed write did not complete");
        probe->received += count;
        return;
    }

    const bool partial = probe->kind == kSplicePartialPipe;
    sbuf_t    *dest    = bufferpoolGetBestFit(pool, count + 6, 64);
    if (probe->kind == kSpliceCloseBeforeRecycle)
    {
        wioClose(io);
        require(probe->closes == 1, "source close missed its inline notification");
        requireClosed(source_fd);
    }
    if (partial)
    {
        sbufSetLength(dest, 2);
        sbufWrite(dest, ">>", 2);
        require(sbufSpliceReadToBuffer(buf, dest, 0) == dest && sbufGetLength(dest) == 2 &&
                    sbufGetLength(buf) == count + 4,
                "zero-byte partial read changed either buffer");
        sbufSpliceReadToBuffer(buf, dest, 2);
        require(sbufGetHeadroom(buf) == 62, "prefix-only read advanced beyond the real prefix");
        sbufSpliceReadToBuffer(buf, dest, 4);
        require(sbufGetHeadroom(buf) == 64 && buf->capacity == 64 + count - 2 && sbufGetLength(buf) == count - 2,
                "mixed prefix/body read left incorrect source accounting");
        require(buf->data == buf->head + buf->initial_headroom,
                "splice body consumption advanced the data pointer into control storage");
        sbufSpliceReadToBuffer(buf, dest, sbufGetLength(buf));
        require(sbufGetLength(buf) == 0 && buf->data == buf->head + buf->initial_headroom &&
                    sbufGetHeadroom(buf) == 64 && buf->capacity == 64,
                "full partial consumption did not leave an empty wrapper");
        bufferpoolReuseBuffer(pool, buf);
    }
    else
    {
        require(sbufSpliceMaterializeToBuffer(buf, dest, pool) == dest,
                "full conversion did not return caller-supplied storage");
    }
    requireSplicePayload(probe, dest, count, partial);
    probe->received += count;
    bufferpoolReuseBuffer(pool, dest);
    if (probe->kind == kSpliceCloseAfterRecycle)
    {
        wioClose(io);
        require(probe->closes == 1, "source close missed its inline notification");
        requireClosed(source_fd);
    }
}

static void runSpliceCase(splice_case_t kind, uint32_t large_size, uint32_t length)
{
    test_env_t env;
    setupWithBufferSize(&env, large_size);
    // With splice disabled, the small tier lacks the headroom required by the TCP reader.
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, kind == kSpliceDisabled ? 0 : 64, 64);
    int            sockets[2];
    wio_t         *io    = socketIO(&env, sockets);
    splice_probe_t probe = {.env = &env, .kind = kind, .length = length};
    int            destination_fds[2];
    if (kind == kSpliceForwardWrite)
    {
        probe.destination = socketIO(&env, destination_fds);
    }
    require(length <= sizeof(probe.data), "splice fixture payload is too large");
    for (uint32_t i = 0; i < length; ++i)
    {
        probe.data[i] = (uint8_t) (i * 17U + 3U);
    }
    weventSetUserData(io, &probe);
    wioSetCallBackRead(io, spliceRead);
    wioSetCallBackClose(io, spliceClosed);
    if (kind != kSpliceDisabled)
    {
        require(wioEnableSplice(io) == 0, "failed to enable splice in fixture");
    }
    require(wioRead(io) == 0, "failed to start splice fixture reads");
    read_test_fd = sockets[0];
    // No data and no EOF: splice and its ordinary fallback must both defer delivery.
    const int deferred_read_error = splice_read_error;
    splice_read_error             = 0;
    io->revents = WW_READ;
    EVENT_PENDING(io);
    require(wloopProcessEvents(env.loop, 0) >= 0 && probe.calls == 0 && wioExists(env.loop, sockets[0]),
            "spurious readiness fabricated payload or closed a live socket");
    splice_read_error = deferred_read_error;
    // Deliveries can exceed the kernel send buffer; feed without blocking the reader's own thread.
    uint32_t supplied = 0;
    for (unsigned int attempt = 0; attempt < 256 && probe.received < length; ++attempt)
    {
        if (supplied < length)
        {
            const ssize_t sent = send(sockets[1], probe.data + supplied, length - supplied, MSG_DONTWAIT);
            if (sent > 0)
                supplied += (uint32_t) sent;
            else
                require(sent < 0 && (errno == EAGAIN || errno == EINTR), "failed to queue splice fixture bytes");
        }
        require(wloopProcessEvents(env.loop, 0) >= 0, "splice fixture dispatch failed");
    }
    require(probe.received == length, "splice dispatch did not consume all queued bytes");
    if (kind == kSpliceRetainPipe || kind == kSpliceRetainPartial)
    {
        require(probe.closes == 1 && probe.held != NULL, "private pipe did not outlive WIO close");
        const int reader = sbufSpliceMetadata(probe.held).pipefd[0], writer = sbufSpliceMetadata(probe.held).pipefd[1];
        sbuf_t *dest = bufferpoolGetLargeBuffer(env.buffers);
        sbufSpliceMaterializeToBuffer(probe.held, dest, env.buffers);
        probe.received = 0;
        if (kind == kSpliceRetainPartial)
            require(sbufGetLength(dest) == length - 2 && memoryEqual(sbufGetRawPtr(dest), probe.data + 2, length - 2),
                    "deferred partial buffer lost remaining pipe bytes");
        else
            requireSplicePayload(&probe, dest, length, false);
        bufferpoolReuseBuffer(env.buffers, dest);
        requireClosed(sockets[0]);
        require(fcntl(reader, F_GETFD) >= 0 && fcntl(writer, F_GETFD) >= 0, "recycled private pipe was closed");
        close(sockets[1]);
    }
    else if (kind == kSpliceCloseBeforeRecycle || kind == kSpliceCloseAfterRecycle || kind == kSpliceWriteError ||
             kind == kSpliceWriteCloseQueue || kind == kSpliceWriteClosed)
    {
        require(probe.closes == 1, "recycling/cancellation callback did not close its WIO");
        requireClosed(sockets[0]);
        close(sockets[1]);
    }
    else
    {
        close(sockets[1]);
        require(wloopProcessEvents(env.loop, 0) >= 0 && probe.closes == 1 && ! wioExists(env.loop, sockets[0]),
                "ordinary EOF confirmation failed to close the connection");
    }
    if (kind == kSpliceForwardWrite)
    {
        uint8_t received[64];
        require(length + 4 <= sizeof(received) &&
                    recv(destination_fds[1], received, sizeof(received), MSG_DONTWAIT) == (ssize_t) length + 4 &&
                    memoryEqual(received, "HEAD", 4) && memoryEqual(received + 4, probe.data, length),
                "forwarded splice read did not reach the destination intact");
        wioClose(probe.destination);
        close(destination_fds[1]);
    }
    write_test_fd = read_test_fd = -1;
    send_error = splice_error = 0;
    teardown(&env);
}

static void testSpliceReadCapacityPreference(void)
{
    const uint32_t large_sizes[] = {LARGE_BUFFER_SIZE_RAM_LOW, LARGE_BUFFER_SIZE_RAM_HIGH};
    for (size_t i = 0; i < ARRAY_SIZE(large_sizes); ++i)
    {
        runSpliceCase(kSpliceConvertPipe, large_sizes[i], 9);
        require(splice_read_requested == SPLICE_PAYLOAD_LIMIT,
                "NIO did not request the independent splice limit with a smaller test inventory pipe");
    }
}

static void testSplicePipeFallback(void)
{
    test_env_t env;
    setup(&env);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int            sockets[2];
    wio_t         *io    = socketIO(&env, sockets);
    splice_probe_t probe = {.env = &env, .kind = kSplicePipeFallback, .length = 9};
    memcpy(probe.data, "123456789", 9);
    weventSetUserData(io, &probe);
    wioSetCallBackRead(io, spliceRead);
    require(wioEnableSplice(io) == 0 && wioRead(io) == 0, "failed to start pipe-fallback reads");
    sbuf_t *held[16];
    for (size_t i = 0; i < ARRAY_SIZE(held); ++i)
    {
        held[i] = bufferpoolGetSpliceBuffer(env.buffers);
        require(held[i] != NULL, "failed to exhaust the fixed test inventory");
    }
    read_test_fd                    = sockets[0];
    splice_read_calls               = 0;
    const unsigned int pipes_before = pipe_calls;
    require(send(sockets[1], probe.data, 9, 0) == 9, "failed to supply pipe-fallback payload");
    require(wloopProcessEvents(env.loop, 0) >= 0 && probe.calls == 1 && probe.received == 9,
            "inventory exhaustion did not deliver ordinary bytes");
    require(pipe_calls == pipes_before && splice_read_calls == 0 && wioIsSpliceEnabled(io) && ! wioIsClosed(io) &&
                wioGetError(io) == 0,
            "inventory exhaustion attempted splice or changed source state");
    bufferpoolReuseBuffer(env.buffers, held[0]);

    probe.received = 0;
    require(send(sockets[1], probe.data, 9, 0) == 9, "failed to supply subsequent splice payload");
    require(wloopProcessEvents(env.loop, 0) >= 0 && probe.calls == 2 && probe.received == 9 &&
                pipe_calls == pipes_before && splice_read_calls == 1,
            "later delivery did not resume splice after an inventory pipe was returned");
    for (size_t i = 1; i < ARRAY_SIZE(held); ++i)
        bufferpoolReuseBuffer(env.buffers, held[i]);
    wioClose(io);
    close(sockets[1]);
    read_test_fd = -1;
    teardown(&env);
}

static void testSpliceReadConditions(void)
{
    for (unsigned int mode = 0; mode < 3; ++mode)
    {
        splice_read_calls = 0;
        splice_read_error = mode == 0 ? EAGAIN : mode == 1 ? EINTR : 0;
        splice_read_limit = mode == 2 ? 4 : SIZE_MAX;
        runSpliceCase(mode == 0 ? kSplicePipeFallback : kSpliceConvertPipe, 4096, 9);
        require(splice_read_error == 0 && splice_read_calls == mode + 3,
                "read loop did not retry transient input or deliver actual short-splice lengths");
        splice_read_limit = SIZE_MAX;
    }
    // Zero splice progress with queued data, errors, a stop request after splice,
    // and a missing callback must settle every transferred or still-local wrapper.
    for (unsigned int mode = 0; mode < 4; ++mode)
    {
        test_env_t env;
        setup(&env);
        bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
        int            sockets[2];
        wio_t         *io    = socketIO(&env, sockets);
        splice_probe_t probe = {.env = &env, .kind = mode == 0 ? kSplicePipeFallback : kSpliceConvertPipe, .length = 9};
        memcpy(probe.data, "123456789", 9);
        weventSetUserData(io, &probe);
        wioSetCallBackClose(io, spliceClosed);
        wioSetPeerWriteShutdownDetection(io, true);
        wioSetCallBackRead(io, mode == 3 ? NULL : spliceRead);
        require(wioEnableSplice(io) == 0 && wioRead(io) == 0, "failed to initialize read-condition fixture");
        read_test_fd              = sockets[0];
        splice_read_eof           = mode == 0;
        splice_read_error         = mode == 1 ? ECONNRESET : 0;
        quiesce_after_splice_read = mode == 2 ? env.loop : NULL;
        require(send(sockets[1], probe.data, 9, 0) == 9, "failed to supply read-condition payload");
        require(wloopProcessEvents(env.loop, 0) >= 0 && probe.calls == (mode == 0 || mode == 2 ? 1U : 0U),
                "read loop lost admitted payload or delivered a terminal or callback-free read");
        if (mode == 2)
        {
            require(probe.received == 9 && wloopQuiesceRequested(env.loop) && ! wloopIsQuiescing(env.loop),
                    "a request between splice and delivery interrupted the admitted turn");
            require(wloopProcessEvents(env.loop, 0) == 0 && wloopIsQuiescing(env.loop),
                    "the next checkpoint did not stop splice delivery");
        }
        if (mode == 1)
        {
            require(probe.closes == 1 && ! wioExists(env.loop, sockets[0]) && probe.close_error == ECONNRESET,
                    "splice read error did not follow normal read closure");
        }
        else
        {
            require(wioExists(env.loop, sockets[0]) && quiesce_after_splice_read == NULL,
                    "suppressed delivery closed its source or missed the quiescence hook");
            require(! wioHasReadEOF(io), "zero splice progress was reported as confirmed read EOF");
            if (mode == 0)
                require(probe.received == 9, "zero splice progress discarded readable ordinary bytes");
        }
        sbuf_t *reused = bufferpoolGetSpliceBuffer(env.buffers);
        require(sbufSpliceMetadata(reused).pipefd[1] == last_splice_read_pipe && sbufSpliceIsReusable(reused),
                "undelivered read leaked its wrapper or retained private-pipe bytes");
        bufferpoolReuseBuffer(env.buffers, reused);
        if (mode != 1)
            wioClose(io);
        close(sockets[1]);
        read_test_fd = -1;
        teardown(&env);
    }
}

static void testDirectSpliceRead(void)
{
    test_env_t env;
    setup(&env);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int            sockets[2];
    wio_t         *io    = socketIO(&env, sockets);
    splice_probe_t probe = {.env = &env, .kind = kSpliceConvertPipe, .length = 9};
    memcpy(probe.data, "123456789", 9);
    weventSetUserData(io, &probe);
    wioSetCallBackRead(io, spliceRead);
    require(wioEnableSplice(io) == 0 && wioRead(io) == 0, "failed to start direct splice read");
    read_test_fd        = sockets[0];
    socket_read_queries = splice_read_calls = 0;
    require(send(sockets[1], probe.data, 9, 0) == 9, "failed to supply direct splice bytes");
    require(wloopProcessEvents(env.loop, 0) >= 0 && probe.received == 9 && probe.calls == 1 && splice_read_calls == 1 &&
                splice_read_requested == 4096 && socket_read_queries == 0,
            "direct splice queried socket availability or required the full requested count");
    wioClose(io);
    close(sockets[1]);
    read_test_fd = -1;
    teardown(&env);
}

typedef struct urgent_read_probe_s
{
    buffer_pool_t *pool;
    uint8_t        data[16];
    uint32_t       received;
    unsigned int   splice_calls;
    unsigned int   ordinary_calls;
} urgent_read_probe_t;

static void urgentRead(wio_t *io, sbuf_t *buf)
{
    urgent_read_probe_t *probe = weventGetUserdata(io);
    if (buf->flags & kSbufFlagSplice)
    {
        ++probe->splice_calls;
        buf = sbufSpliceMaterializeToBuffer(buf, bufferpoolGetLargeBuffer(probe->pool), probe->pool);
    }
    else
    {
        ++probe->ordinary_calls;
    }
    require(sbufGetLength(buf) <= sizeof(probe->data) - probe->received, "urgent fixture received excess data");
    memcpy(probe->data + probe->received, sbufGetRawPtr(buf), sbufGetLength(buf));
    probe->received += sbufGetLength(buf);
    bufferpoolReuseBuffer(probe->pool, buf);
}

static void testSpliceUrgentRead(void)
{
    for (unsigned int mode = 0; mode < 4; ++mode)
    {
        test_env_t env;
        setup(&env);
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        require(listener >= 0, "failed to create urgent fixture listener");
        struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        require(bind(listener, (struct sockaddr *) &address, sizeof(address)) == 0 && listen(listener, 1) == 0,
                "failed to bind urgent fixture listener");
        socklen_t size = sizeof(address);
        require(getsockname(listener, (struct sockaddr *) &address, &size) == 0, "failed to get urgent fixture port");
        int sender = socket(AF_INET, SOCK_STREAM, 0);
        require(sender >= 0 && connect(sender, (struct sockaddr *) &address, sizeof(address)) == 0,
                "failed to connect urgent fixture sender");
        int receiver = accept(listener, NULL, NULL);
        require(receiver >= 0, "failed to accept urgent fixture connection");
        close(listener);
        const int inline_urgent = mode & 1U;
        const int nodelay       = 1;
        require(setsockopt(receiver, SOL_SOCKET, SO_OOBINLINE, &inline_urgent, sizeof(inline_urgent)) == 0 &&
                    setsockopt(sender, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)) == 0,
                "failed to configure urgent fixture sockets");
        wio_t              *io    = wioGet(env.loop, receiver);
        require(io != NULL, "could not adopt urgent fixture receiver");
        urgent_read_probe_t probe = {.pool = env.buffers};
        weventSetUserData(io, &probe);
        wioSetCallBackRead(io, urgentRead);
        require(wioEnableSplice(io) == 0 && wioRead(io) == 0, "failed to start urgent fixture reads");
        require(send(sender, "AAA", 3, 0) == 3 && send(sender, "!", 1, MSG_OOB) == 1 && send(sender, "BBB", 3, 0) == 3,
                "failed to supply urgent fixture payload");
        const bool half_closed = mode >= 2;
        if (half_closed)
            require(shutdown(sender, SHUT_WR) == 0, "failed to half-close urgent fixture sender");
        const uint32_t expected = inline_urgent ? 7 : 6;
        for (unsigned int attempt = 0;
             attempt < 32 && (probe.received < expected || (half_closed && wioExists(env.loop, receiver)));
             ++attempt)
            require(wloopProcessEvents(env.loop, 10) >= 0, "urgent fixture dispatch failed");
        require(probe.received == expected && memoryEqual(probe.data, inline_urgent ? "AAA!BBB" : "AAABBB", expected) &&
                    probe.splice_calls > 0 && probe.ordinary_calls > 0,
                "splice stalled or lost bytes at an urgent boundary");
        if (half_closed)
        {
            require(! wioExists(env.loop, receiver),
                    "urgent EOF did not close after all ordinary bytes were delivered");
        }
        else
        {
            const unsigned int previous_splices = probe.splice_calls;
            require(wioExists(env.loop, receiver) && wioIsSpliceEnabled(io) && send(sender, "CCC", 3, 0) == 3,
                    "ordinary fallback disabled splice or closed the source");
            for (unsigned int attempt = 0; attempt < 32 && probe.received < expected + 3; ++attempt)
                require(wloopProcessEvents(env.loop, 10) >= 0, "post-urgent dispatch failed");
            require(probe.received == expected + 3 && memoryEqual(probe.data + expected, "CCC", 3) &&
                        probe.splice_calls > previous_splices,
                    "reads did not resume splice after the urgent boundary");
            wioClose(io);
        }
        close(sender);
        teardown(&env);
    }
}

typedef struct deferred_reads_s
{
    sbuf_t      *buffers[2];
    unsigned int count;
} deferred_reads_t;

static void deferSpliceRead(wio_t *io, sbuf_t *buf)
{
    deferred_reads_t *held = weventGetUserdata(io);
    require(held->count < 2 && sbufGetLength(buf) == 3 && sbufIsSplice(buf), "invalid deferred read wrapper");
    held->buffers[held->count++] = buf;
    if (held->count == 2)
    {
        const int fd = wioGetFD(io);
        wioClose(io);
        requireClosed(fd);
    }
}

static void testDeferredSpliceReads(void)
{
    test_env_t env;
    setup(&env);
    int              sockets[2];
    wio_t           *io   = socketIO(&env, sockets);
    deferred_reads_t held = {0};
    weventSetUserData(io, &held);
    wioSetCallBackRead(io, deferSpliceRead);
    require(wioEnableSplice(io) == 0 && wioRead(io) == 0, "failed to start deferred splice reads");
    read_test_fd      = sockets[0];
    splice_read_limit = 3;
    require(send(sockets[1], "AAABBB", 6, 0) == 6, "failed to supply independent read bodies");
    for (unsigned int attempt = 0; attempt < 4 && held.count < 2; ++attempt)
        require(wloopProcessEvents(env.loop, 0) >= 0, "deferred read dispatch failed");
    requireClosed(sockets[0]);
    require(held.count == 2 &&
                sbufSpliceMetadata(held.buffers[0]).pipefd[0] != sbufSpliceMetadata(held.buffers[1]).pipefd[0],
            "unconsumed callback prevented a later independent read");
    sbuf_t *dest = bufferpoolGetLargeBuffer(env.buffers);
    sbufSpliceMaterializeToBuffer(held.buffers[1], dest, env.buffers);
    require(sbufGetLength(dest) == 3 && memoryEqual(sbufGetRawPtr(dest), "BBB", 3), "B consumed A's bytes");
    sbufSpliceMaterializeToBuffer(held.buffers[0], dest, env.buffers);
    require(sbufGetLength(dest) == 3 && memoryEqual(sbufGetRawPtr(dest), "AAA", 3), "deferred A lost its bytes");
    bufferpoolReuseBuffer(env.buffers, dest);
    close(sockets[1]);
    read_test_fd      = -1;
    splice_read_limit = SIZE_MAX;
    teardown(&env);
}

static sbuf_t *makeSpliceWriteBuffer(test_env_t *env, wio_t *source, int peer, const char *body, const char *prefix)
{
    const uint32_t body_bytes = (uint32_t) strlen(body), prefix_bytes = (uint32_t) strlen(prefix);
    sbuf_t        *buf = bufferpoolGetSpliceBuffer(env->buffers);
    require(buf != NULL, "failed to check out write fixture pipe");
    if (body_bytes != 0)
    {
        require(send(peer, body, body_bytes, 0) == (ssize_t) body_bytes, "failed to supply splice write body");
        require(__real_splice(
                    wioGetFD(source), NULL, sbufSpliceMetadata(buf).pipefd[1], NULL, body_bytes, SPLICE_F_NONBLOCK) ==
                    (ssize_t) body_bytes,
                "failed to fill write fixture pipe");
    }
    buf->capacity = (uint32_t) sbufGetInitialHeadroom(buf) + body_bytes;
    sbufSetLength(buf, body_bytes);
    sbufShiftLeft(buf, prefix_bytes);
    sbufWrite(buf, prefix, prefix_bytes);
    return buf;
}

static void testSpliceBufferQueue(void)
{
    test_env_t env;
    setup(&env);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int            sockets[2];
    wio_t         *source   = socketIO(&env, sockets);
    buffer_queue_t queue    = bufferqueueCreate(1);
    sbuf_t        *a        = makeSpliceWriteBuffer(&env, source, sockets[1], "AAA", "a:");
    sbuf_t        *b        = makeSpliceWriteBuffer(&env, source, sockets[1], "BBB", "b:");
    sbuf_t        *empty    = bufferpoolGetSpliceBuffer(env.buffers);
    sbuf_t        *ordinary = bufferpoolGetSmallBuffer(env.buffers);
    sbufSetLength(ordinary, 6);
    sbufWrite(ordinary, "NORMAL", 6);
    ordinary = bufferqueuePushBack(&queue, ordinary);
    require(bufferqueuePushFront(&queue, a) == a && bufferqueuePushBack(&queue, empty) == empty &&
                bufferqueueTryPushBack(&queue, &b),
            "mixed queue insertion failed or replaced a splice wrapper");
    require(bufferqueueGetEntryCount(&queue) == 4 && bufferqueueGetLength(&queue) == 16 &&
                bufferqueueFront(&queue) == a,
            "mixed queue lost entries, order, or logical byte accounting");
    size_t charge =
        sbufGetQueueCharge(a) + sbufGetQueueCharge(ordinary) + sbufGetQueueCharge(empty) + sbufGetQueueCharge(b);
    require(bufferqueueGetCharge(&queue) == charge, "mixed queue omitted ordinary, empty or splice charge");

    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {16, charge});
    require(bufferqueueTryAttachBudget(&queue, &budget) && budget.used.charge == charge &&
                bufferqueueGetEntryCount(&queue) == 4,
            "populated mixed queue exact attachment failed");
    buffer_budget_t destination;
    bufferbudgetInit(&destination, (buffer_budget_cost_t) {16, charge});
    require(bufferqueueTryRebindBudget(&queue, &destination) && queue.budget == &destination &&
                budget.used.bytes == 0 && budget.used.charge == 0 && destination.used.bytes == 16 &&
                destination.used.charge == charge && bufferqueueGetEntryCount(&queue) == 4 &&
                bufferqueueFront(&queue) == a,
            "mixed queue rebinding lost retained identity or accounting");
    require(bufferqueueTryRebindBudget(&queue, &budget) && destination.used.bytes == 0 && destination.used.charge == 0,
            "mixed queue return rebinding retained destination usage");
    buffer_budget_reservation_t active = {0};
    charge -= sbufGetQueueCharge(a);
    require(bufferqueuePopFrontReserved(&queue, &active) == a && bufferqueueGetLength(&queue) == 11,
            "splice pop changed identity or queue accounting");
    require(bufferqueueGetCharge(&queue) == charge, "popped splice allocation remained charged to queue");
    sbuf_t *dest = bufferpoolGetLargeBuffer(env.buffers);
    sbufSpliceReadToBuffer(a, dest, 3);
    require(sbufGetLength(dest) == 3 && memoryEqual(sbufGetRawPtr(dest), "a:A", 3),
            "queued splice lost its real prefix or body");
    require(budget.used.bytes == 16 && budget.used.charge == charge + active.cost.charge &&
                bufferqueueGetEntryCount(&queue) == 3,
            "mixed active retention disappeared");
    bufferbudgetReservationReduce(&active, bufferbudgetGetCost(a));
    require(active.cost.bytes == 2 && active.cost.charge == sbufGetQueueCharge(a) && budget.used.bytes == 13,
            "splice reservation retained consumed bytes or charge");
    bufferbudgetReservationRelease(&active);
    require(bufferqueuePushFront(&queue, a) == a && bufferqueueGetLength(&queue) == 13 &&
                bufferqueueGetEntryCount(&queue) == 4,
            "partial splice reinsertion changed ownership or byte accounting");
    charge += sbufGetQueueCharge(a);
    require(bufferqueueGetCharge(&queue) == charge, "splice reinsertion used its old capacity charge");
    require(active.budget == NULL && budget.used.bytes == 13 && budget.used.charge == charge,
            "splice reservation reconciliation or reinsertion double charged");
    wioClose(source);
    requireClosed(sockets[0]);
    close(sockets[1]);

    sbufSpliceMaterializeToBuffer(bufferqueuePopFront(&queue), dest, env.buffers);
    require(sbufGetLength(dest) == 2 && memoryEqual(sbufGetRawPtr(dest), "AA", 2),
            "queued remainder depended on the source or read another pipe's bytes");
    require(bufferqueuePopFront(&queue) == ordinary && ordinary->flags == 0 && sbufGetLength(ordinary) == 6 &&
                memoryEqual(sbufGetRawPtr(ordinary), "NORMAL", 6),
            "mixed queue changed ordinary payload or entry order");
    bufferpoolReuseBuffer(env.buffers, ordinary);
    require(bufferqueuePopFront(&queue) == empty, "zero-length splice entry was dropped");
    bufferpoolReuseBuffer(env.buffers, empty);
    require(bufferqueuePopFront(&queue) == b, "queue replaced the second private body");
    sbufSpliceMaterializeToBuffer(b, dest, env.buffers);
    require(sbufGetLength(dest) == 5 && memoryEqual(sbufGetRawPtr(dest), "b:BBB", 5),
            "queue mixed independent private bodies");
    bufferpoolReuseBuffer(env.buffers, dest);
    require(bufferqueueGetEntryCount(&queue) == 0 && bufferqueueGetLength(&queue) == 0 &&
                bufferqueueGetCharge(&queue) == 0 && bufferqueueFront(&queue) == NULL &&
                bufferqueuePopFront(&queue) == NULL,
            "drained mixed queue retained entries or bytes");
    bufferbudgetAssertEmpty(&budget);
    testWorkerUnbindWID();
    bufferqueueDestroy(&queue);
    testWorkerBindWID(0);
    teardown(&env);
}

static void testSpliceQueueCleanupAndRefusal(void)
{
    test_env_t env;
    setup(&env);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int    sockets[2];
    wio_t *source = socketIO(&env, sockets);
    for (unsigned int mode = 0; mode < 3; ++mode)
    {
        buffer_queue_t queue    = bufferqueueCreate(1);
        sbuf_t        *ordinary = bufferpoolGetSmallBuffer(env.buffers);
        sbufSetLength(ordinary, 1);
        sbufWrite(ordinary, "X", 1);
        ordinary                                = bufferqueuePushBack(&queue, ordinary);
        sbuf_t                        *buf      = makeSpliceWriteBuffer(&env, source, sockets[1], "OLD", "prefix:");
        const splice_buffer_metadata_t metadata = sbufSpliceMetadata(buf);
        const size_t                   length = buf->len, cursor = sbufGetHeadroom(buf), capacity = buf->capacity;
        if (mode == 0)
        {
            // Refused growth in either direction must leave ownership and the private body untouched.
            for (unsigned int front = 0; front < 2; ++front)
            {
                sbuf_t *input         = buf;
                fail_queue_allocation = true;
                const bool accepted =
                    front ? bufferqueueTryPushFront(&queue, &input) : bufferqueueTryPushBack(&queue, &input);
                int available = -1;
                require(! accepted && ! fail_queue_allocation && input == buf && buf->len == length &&
                            sbufGetHeadroom(buf) == cursor && buf->capacity == capacity &&
                            sbufSpliceMetadata(buf).pipefd[0] == metadata.pipefd[0] &&
                            sbufSpliceMetadata(buf).pipefd[1] == metadata.pipefd[1] &&
                            ioctl(metadata.pipefd[0], FIONREAD, &available) == 0 && available == 3 &&
                            memoryEqual(sbufGetRawPtr(buf), "prefix:", 7) && bufferqueueGetEntryCount(&queue) == 1 &&
                            bufferqueueGetLength(&queue) == 1 && bufferqueueFront(&queue) == ordinary &&
                            bufferqueueGetCharge(&queue) == sbufGetQueueCharge(ordinary),
                        "refused splice insertion consumed ownership, data, or queue state");
            }
        }
        bufferqueuePushBack(&queue, bufferpoolGetSpliceBuffer(env.buffers));
        bufferqueuePushBack(&queue, makeSpliceWriteBuffer(&env, source, sockets[1], "", "header"));
        require(bufferqueuePushBack(&queue, buf) == buf, "queue replaced a splice allocation");
        pipe_read_fd                    = metadata.pipefd[0];
        pipe_read_error                 = mode == 1 ? EINTR : mode == 2 ? EIO : 0;
        const unsigned int pipes_before = pipe_calls;
        bufferqueueDestroy(&queue);
        require(bufferqueueGetCharge(&queue) == 0 && bufferqueueGetLength(&queue) == 0 &&
                    bufferqueueGetEntryCount(&queue) == 0,
                "queue destruction retained accounting or entries");
        require(pipe_read_error == 0 && pipe_calls == pipes_before,
                "queue cleanup skipped its drain or created a pipe");
        pipe_read_fd = -1;
        if (mode == 2)
        {
            requireClosed(metadata.pipefd[0]);
            requireClosed(metadata.pipefd[1]);
        }
        sbuf_t *reused = bufferpoolGetSpliceBuffer(env.buffers);
        require(reused != NULL && (mode == 2 || reused == buf) && sbufSpliceIsReusable(reused),
                "queue destruction lost a reusable buffer");
        if (mode == 2)
        {
            require(sbufSpliceMetadata(reused).pipefd[0] >= 0 && sbufSpliceMetadata(reused).pipefd[1] >= 0 &&
                        pipe_calls == pipes_before,
                    "checkout created a replacement instead of borrowing a remaining inventory pipe");
        }
        else
        {
            require(sbufSpliceMetadata(reused).pipefd[0] == metadata.pipefd[0] &&
                        sbufSpliceMetadata(reused).pipefd[1] == metadata.pipefd[1] &&
                        fcntl(metadata.pipefd[0], F_GETFD) >= 0 && fcntl(metadata.pipefd[1], F_GETFD) >= 0,
                    "queue destruction discarded a healthy reusable pipe");
        }
        bufferpoolReuseBuffer(env.buffers, reused);
        sbuf_t *fresh = makeSpliceWriteBuffer(&env, source, sockets[1], "NEW", "");
        sbuf_t *dest  = bufferpoolGetLargeBuffer(env.buffers);
        sbufSpliceMaterializeToBuffer(fresh, dest, env.buffers);
        require(sbufGetLength(dest) == 3 && memoryEqual(sbufGetRawPtr(dest), "NEW", 3),
                "queue cleanup left stale body bytes in a reused pipe");
        bufferpoolReuseBuffer(env.buffers, dest);
    }
    wioClose(source);
    close(sockets[1]);
    teardown(&env);
}

static void testSpliceMaterializationRetries(void)
{
    test_env_t env;
    setup(&env);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int    sockets[2];
    wio_t *source = socketIO(&env, sockets);
    for (unsigned int partial = 0; partial < 2; ++partial)
    {
        // Interrupt before reading, accumulate short reads, then interrupt after progress.
        for (unsigned int mode = 0; mode < 3; ++mode)
        {
            sbuf_t *buf  = makeSpliceWriteBuffer(&env, source, sockets[1], "123456789", "HEAD");
            sbuf_t *dest = bufferpoolGetLargeBuffer(env.buffers);
            sbufSetLength(dest, 2);
            sbufWrite(dest, ">>", 2);
            pipe_read_fd          = sbufSpliceMetadata(buf).pipefd[0];
            pipe_read_error       = mode == 1 ? 0 : EINTR;
            pipe_read_limit       = mode == 0 ? SIZE_MAX : 2;
            pipe_read_calls       = 0;
            pipe_read_error_after = mode == 2 ? 1 : 0;
            if (partial)
            {
                require(sbufSpliceReadToBuffer(buf, dest, 7) == dest && sbufGetLength(dest) == 9 &&
                            memoryEqual(sbufGetRawPtr(dest), ">>HEAD123", 9) && sbufGetHeadroom(dest) == 64,
                        "partial retries changed appended bytes or destination padding");
                int available = -1;
                require(sbufGetLength(buf) == 6 && sbufGetHeadroom(buf) == 64 && buf->capacity == 70 &&
                            ioctl(pipe_read_fd, FIONREAD, &available) == 0 && available == 6,
                        "partial retries changed the remaining private body or source accounting");
            }
            else
            {
                require(sbufSpliceMaterializeToBuffer(buf, dest, env.buffers) == dest && sbufGetLength(dest) == 13 &&
                            memoryEqual(sbufGetRawPtr(dest), "HEAD123456789", 13) && sbufGetHeadroom(dest) == 60,
                        "conversion retries changed payload order or left headroom");
            }
            const unsigned int expected_reads = mode == 0 ? 2 : (partial ? 2 : 5) + (mode == 2 ? 1 : 0);
            require(pipe_read_error == 0 && pipe_read_calls == expected_reads && dest->flags == 0 &&
                        sbufGetInitialHeadroom(dest) == 64,
                    "materialization failed to retry interrupted/short reads or preserve ordinary storage");
            pipe_read_fd          = -1;
            pipe_read_limit       = SIZE_MAX;
            pipe_read_error_after = 0;
            if (partial)
            {
                sbufSpliceMaterializeToBuffer(buf, dest, env.buffers);
                require(sbufGetLength(dest) == 6 && memoryEqual(sbufGetRawPtr(dest), "456789", 6),
                        "partial retry consumed bytes belonging to the remainder");
            }
            bufferpoolReuseBuffer(env.buffers, dest);
        }
    }
    wioClose(source);
    close(sockets[1]);
    teardown(&env);
}

static void testPrivateBodies(void)
{
    test_env_t env;
    setup(&env);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int          sockets[2];
    wio_t       *source = socketIO(&env, sockets);
    sbuf_t      *empty  = bufferpoolGetSpliceBuffer(env.buffers);
    require(empty != NULL, "failed to check out empty conversion fixture");
    sbufSpliceClosePipe(empty);
    unsigned int before      = pipe_calls;
    sbuf_t      *prefix_dest = bufferpoolGetLargeBuffer(env.buffers);
    require(sbufSpliceReadToBuffer(empty, prefix_dest, 0) == prefix_dest && sbufGetLength(empty) == 0 &&
                sbufGetLength(prefix_dest) == 0,
            "zero-byte partial read rejected an unused splice wrapper");
    sbufSpliceMaterializeToBuffer(empty, prefix_dest, env.buffers);
    require(sbufGetLength(prefix_dest) == 0 && prefix_dest->flags == 0 && pipe_calls == before,
            "empty conversion changed the payload or created a pipe");
    empty = bufferpoolGetSpliceBuffer(env.buffers);
    require(empty != NULL, "failed to check out prefix-only fixture");
    sbufSpliceClosePipe(empty);
    before = pipe_calls;
    sbufShiftLeft(empty, 2);
    sbufWrite(empty, "hi", 2);
    require(pipe_calls == before, "unused/prefix-only wrapper created a pipe");
    sbufSpliceReadToBuffer(empty, prefix_dest, 1);
    require(sbufGetLength(prefix_dest) == 1 && memoryEqual(sbufGetRawPtr(prefix_dest), "h", 1) &&
                sbufGetLength(empty) == 1 && sbufGetHeadroom(empty) == 63 && pipe_calls == before,
            "prefix-only partial read changed the remainder or created a pipe");
    sbufSpliceMaterializeToBuffer(empty, prefix_dest, env.buffers);
    require(sbufGetLength(prefix_dest) == 1 && memoryEqual(sbufGetRawPtr(prefix_dest), "i", 1) && pipe_calls == before,
            "prefix-only conversion needed a source or pipe");
    bufferpoolReuseBuffer(env.buffers, prefix_dest);
    require(wioEnableSplice(source) == 0 && pipe_calls == before, "enabling splice created a pipe");
    sbuf_t                  *a  = makeSpliceWriteBuffer(&env, source, sockets[1], "AAA", "a:");
    splice_buffer_metadata_t ma = sbufSpliceMetadata(a);
    require(pipe_calls == before, "first transfer created a pipe after startup");
    sbuf_t                  *b  = makeSpliceWriteBuffer(&env, source, sockets[1], "BBB", "b:");
    splice_buffer_metadata_t mb = sbufSpliceMetadata(b);
    require(ma.pipefd[0] != mb.pipefd[0], "bodies share a pipe or retain a source");
    wioClose(source);
    requireClosed(sockets[0]);
    int replacement[2];
    require(socketpair(AF_UNIX, SOCK_STREAM, 0, replacement) == 0, "replacement socketpair failed");
    if (replacement[0] != sockets[0])
    {
        require(dup2(replacement[0], sockets[0]) == sockets[0], "source descriptor number could not be reused");
        close(replacement[0]);
    }
    close(sockets[1]);
    sockets[1]   = replacement[1];
    source       = wioGet(env.loop, sockets[0]);
    require(source != NULL, "could not adopt the replacement splice source");
    sbuf_t *dest = bufferpoolGetLargeBuffer(env.buffers);
    sbufSpliceReadToBuffer(b, dest, 3);
    sbufSpliceReadToBuffer(b, dest, 2);
    require(sbufGetLength(dest) == 5 && memoryEqual(sbufGetRawPtr(dest), "b:BBB", 5),
            "reverse partial read mixed bodies");
    bufferpoolReuseBuffer(env.buffers, b);
    sbufSpliceMaterializeToBuffer(a, dest, env.buffers);
    require(memoryEqual(sbufGetRawPtr(dest), "a:AAA", 5), "reverse consumption damaged A");
    before = pipe_calls;
    a      = makeSpliceWriteBuffer(&env, source, sockets[1], "OLD", "prefix");
    ma     = sbufSpliceMetadata(a);
    require(pipe_calls == before, "empty pool reuse recreated a pipe");
    pipe_read_fd    = ma.pipefd[0];
    pipe_read_error = EINTR;
    bufferpoolReuseBuffer(env.buffers, a);
    require(pipe_read_error == 0, "discard did not retry EINTR");
    pipe_read_fd = -1;
    a        = makeSpliceWriteBuffer(&env, source, sockets[1], "NEW", "");
    require(sbufSpliceMetadata(a).pipefd[0] == ma.pipefd[0], "discard replaced a healthy pair");
    sbufSpliceMaterializeToBuffer(a, dest, env.buffers);
    require(sbufGetLength(dest) == 3 && memoryEqual(sbufGetRawPtr(dest), "NEW", 3), "discard left stale bytes");
    a           = makeSpliceWriteBuffer(&env, source, sockets[1], "BAD", "");
    ma          = sbufSpliceMetadata(a);
    pipe_read_fd    = ma.pipefd[0];
    pipe_read_error = EIO;
    bufferpoolReuseBuffer(env.buffers, a);
    requireClosed(ma.pipefd[0]);
    requireClosed(ma.pipefd[1]);
    before = pipe_calls;
    a = bufferpoolGetSpliceBuffer(env.buffers);
    require(a != NULL && sbufSpliceMetadata(a).pipefd[0] >= 0 && sbufSpliceIsReusable(a) && pipe_calls == before,
            "checkout created a replacement instead of borrowing a remaining inventory pipe");
    bufferpoolReuseBuffer(env.buffers, a);
    pipe_read_fd = -1;
    bufferpoolReuseBuffer(env.buffers, dest);
    wioClose(source);
    close(sockets[1]);
    teardown(&env);
}

static void testPrivateCancellation(void)
{
    // Direct rejection, overflow, queued error, forced close, close timeout, loop teardown, interrupted drain.
    for (unsigned int mode = 0; mode < 7; ++mode)
    {
        test_env_t env;
        setup(&env);
        bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
        int     source_fds[2], dest_fds[2];
        wio_t  *source = socketIO(&env, source_fds);
        wio_t  *dest   = socketIO(&env, dest_fds);
        socket_callback_t state  = {0};
        wioSetContext(dest, &state);
        wioSetCallBackClose(dest, observeSocketClose);
        sbuf_t *a      = makeSpliceWriteBuffer(&env, source, source_fds[1], "AAA", "prefix");
        sbuf_t *b      = makeSpliceWriteBuffer(&env, source, source_fds[1], "BBB", "");
        if (mode == 0)
        {
            require(wloopRequestQuiesce(env.loop), "failed to request write quiescence");
            wloopBeginQuiesce(env.loop);
            require(wioWrite(dest, a) == -1, "closed admission accepted a write");
        }
        else
        {
            write_test_fd = dest_fds[0];
            send_error    = EAGAIN;
            if (mode == 1)
            {
                // Force rejection while A still owns its private pipe body.
                sbuf_t *filler = sbufCreate(MAX_WRITE_BUFSIZE - kCpuLineCacheSize);
                sbufAppendBytesInPlace(filler, "x", 1);
                require(wioWrite(dest, filler) == 0 &&
                            wioGetWriteCharge(dest) + sbufGetQueueCharge(a) > MAX_WRITE_BUFSIZE,
                        "failed to fill the write budget before the splice write");
            }
            const int result = wioWrite(dest, a);
            if (mode == 1)
            {
                require(result == kWioWriteTerminal && state.closes == 1 && state.error == WERR_OVER_LIMIT &&
                            ! wioExists(env.loop, dest_fds[0]),
                        "splice overflow did not close the socket and release queued storage");
            }
            else if (mode == 2)
            {
                send_error = EPIPE;
                require(wloopProcessEvents(env.loop, 0) >= 0 && state.closes == 1 && state.error == EPIPE,
                        "queued splice error did not retire the socket");
            }
            else if (mode == 3)
                wioClose(dest);
            else if (mode == 4)
            {
                wioSetCloseTimeout(dest, 1);
                wioCloseAfterDrain(dest);
                require(wioExists(env.loop, dest_fds[0]) && wioIsDraining(dest), "close timeout was not armed");
                // Let the real pending dispatcher own the expiring one-shot.
                for (int attempts = 0; attempts < 100 && state.closes == 0; ++attempts)
                {
                    send_error = EAGAIN;
                    usleep(1000);
                    require(wloopProcessEvents(env.loop, 0) >= 0, "deadline dispatch failed");
                }
                require(state.closes == 1 && state.error == ETIMEDOUT && ! wioExists(env.loop, dest_fds[0]),
                        "graceful close timed out without retiring the descriptor");
            }
            else if (mode == 6)
            {
                wioCloseAfterDrain(dest);
                require(state.closes == 0 && wioIsDraining(dest), "queued splice write did not enter drain");
                wioClose(dest);
                require(state.closes == 1 && ! wioExists(env.loop, dest_fds[0]) && wloopNTimers(env.loop) == 0,
                        "immediate close left an active drain or deadline");
                requireClosed(dest_fds[0]);
            }
        }
        sbuf_t *real = bufferpoolGetLargeBuffer(env.buffers);
        sbufSpliceMaterializeToBuffer(b, real, env.buffers);
        require(sbufGetLength(real) == 3 && memoryEqual(sbufGetRawPtr(real), "BBB", 3),
                "canceling A damaged B's private body");
        bufferpoolReuseBuffer(env.buffers, real);
        write_test_fd = -1;
        send_error = splice_error = 0;
        close(source_fds[1]);
        close(dest_fds[1]);
        teardown(&env);
        require(state.closes == 1, "splice cancellation did not notify exactly once");
    }
}

static void countWriteCallback(wio_t *io)
{
    unsigned int *calls = weventGetUserdata(io);
    ++*calls;
}

typedef enum splice_write_case_e
{
    kWritePiped,
    kWriteOpenDataPrefix,
    kWriteEmpty,
    kWritePrefixOnly,
    kWriteShortPrefix,
    kWriteShortBody,
    kWriteBodyAgain,
    kWritePrefixInterrupted,
    kWriteBodyInterrupted,
    kWriteMixedQueue,
    kWriteGracefulClose,
    kWriteSocketBackpressure
} splice_write_case_t;

static void observeSpliceDrain(wio_t *io)
{
    require(write_queue_is_empty(&io->write_queue) && wioGetWriteBufSize(io) == 0 && wioGetWriteCharge(io) == 0,
            "splice drain retained queued bytes or storage");
}

static void testSpliceWrite(splice_write_case_t kind)
{
    test_env_t env;
    setup(&env);
    require(wloopPrepareWakeup(env.loop), "could not prepare the wake before allocating the test sockets");
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int    source_fds[2], destination_fds[2];
    wio_t *source      = socketIO(&env, source_fds);
    wio_t *destination = socketIO(&env, destination_fds);
    require(wioEnableSplice(source) == 0, "failed to enable splice writes");
    unsigned int callbacks = 0;
    weventSetUserData(destination, &callbacks);
    wioSetCallBackWrite(destination, countWriteCallback);
    const char *body   = kind == kWriteEmpty || kind == kWritePrefixOnly ? "" : "123456789";
    const char *prefix = kind == kWriteEmpty || kind == kWriteBodyInterrupted ? ""
                         : kind == kWriteOpenDataPrefix                       ? "OPENOPENDATADATA"
                         : kind == kWriteShortPrefix                          ? "HEADHEAD"
                                                                              : "HEAD";
    char        expected[64];
    snprintf(expected, sizeof(expected), "%s%s", prefix, body);
    sbuf_t *buf         = makeSpliceWriteBuffer(&env, source, source_fds[1], body, prefix);
    write_test_fd       = destination_fds[0];
    int    first_write  = (int) strlen(expected);
    size_t filler_bytes = 0;
    switch (kind)
    {
    case kWriteShortPrefix:
        send_limit   = 2;
        splice_error = EAGAIN; // Reached only after several queued prefix writes.
        first_write  = 2;
        break;
    case kWriteShortBody:
        splice_limit = 3;
        first_write  = 7;
        break;
    case kWriteBodyAgain:
    case kWriteMixedQueue:
    case kWriteGracefulClose:
        splice_error = EAGAIN;
        first_write  = 4;
        break;
    case kWritePrefixInterrupted:
        send_error  = EINTR;
        first_write = 0;
        break;
    case kWriteBodyInterrupted:
        splice_error = EINTR;
        first_write  = 0;
        break;
    case kWriteSocketBackpressure: {
        const int size = 4096;
        require(setsockopt(destination_fds[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0,
                "failed to bound the destination send buffer");
        char filler[512];
        memset(filler, 'x', sizeof(filler));
        ssize_t sent;
        while ((sent = send(destination_fds[0], filler, sizeof(filler), 0)) > 0)
        {
            filler_bytes += (size_t) sent;
            require(filler_bytes < 1024U * 1024U, "destination send buffer did not fill");
        }
        require(sent == -1 && errno == EAGAIN && filler_bytes != 0, "failed to create actual socket backpressure");
        first_write = 0;
        break;
    }
    default:
        break;
    }
    observed_send_count = observed_splice_count = 0;
    observe_write_flags                         = true;
    const size_t initial_charge                 = sbufGetQueueCharge(buf);
    require(wioWrite(destination, buf) == first_write, "splice write returned incorrect progress");
    const bool queued = first_write < (int) strlen(expected);
    require(wioGetWriteBufSize(destination) == strlen(expected) - (size_t) first_write &&
                wioGetWriteCharge(destination) == (queued ? initial_charge : 0),
            "splice queue lost remaining bytes or the original capacity charge");
    if (queued)
    {
        require(write_queue_front(&destination->write_queue)->buf == buf && sbufIsSplice(buf),
                "splice remainder was not queued as a pipe-backed wrapper");
        const uint32_t prefix_sent = min((uint32_t) first_write, (uint32_t) strlen(prefix));
        require(sbufGetHeadroom(buf) == 64U - strlen(prefix) + prefix_sent &&
                    buf->capacity == 64U + strlen(body) - ((uint32_t) first_write - prefix_sent),
                "partial write moved the descriptor cursor or retained incorrect logical capacity");
    }
    if (kind == kWriteBodyAgain)
    {
        splice_error = EINTR; // The first queued retry must also preserve the remainder.
    }
    if (kind == kWriteMixedQueue)
    {
        const unsigned int before = callbacks;
        sbuf_t            *empty  = makeSpliceWriteBuffer(&env, source, source_fds[1], "", "");
        require(wioWriteWithHint(destination, empty, true) == 0 && callbacks == before &&
                    wioGetWriteCharge(destination) == initial_charge,
                "empty splice write reported progress or changed the queued charge");
        sbuf_t *independent = makeSpliceWriteBuffer(&env, source, source_fds[1], "BBB", "b:");
        sbuf_t *converted   = bufferpoolGetLargeBuffer(env.buffers);
        sbufSpliceMaterializeToBuffer(independent, converted, env.buffers);
        require(memoryEqual(sbufGetRawPtr(converted), "b:BBB", 5), "B conversion consumed queued A");
        bufferpoolReuseBuffer(env.buffers, converted);
        sbuf_t *ordinary = bufferpoolGetSmallBuffer(env.buffers);
        sbufSetLength(ordinary, 8);
        sbufWrite(ordinary, "|NORMAL|", 8);
        require(wioWrite(destination, ordinary) == 0, "ordinary data bypassed the older splice remainder");
        sbuf_t *next = makeSpliceWriteBuffer(&env, source, source_fds[1], "abc", "NEXT");
        require(wioWrite(destination, next) == 0, "queued second wrapper did not enter its private pipe");
        strcat(expected, "|NORMAL|NEXTabc");
        require(wioGetWriteBufSize(destination) == strlen(expected) - (size_t) first_write,
                "mixed write queue lost logical byte accounting");
    }
    wioClose(source);
    requireClosed(source_fds[0]);
    if (kind == kWriteGracefulClose)
    {
        wioSetCallBackClose(destination, observeSpliceDrain);
        wioCloseAfterDrain(destination);
        require(wioExists(env.loop, destination_fds[0]) && wioIsDraining(destination),
                "graceful close discarded a splice queue");
    }
    while (filler_bytes != 0)
    {
        char    filler[512];
        ssize_t got = recv(destination_fds[1], filler, min(filler_bytes, sizeof(filler)), MSG_DONTWAIT);
        require(got > 0, "failed to drain the backpressure fixture");
        filler_bytes -= (size_t) got;
    }
    for (unsigned int attempt = 0;
         attempt < 16 && wioExists(env.loop, destination_fds[0]) && ! write_queue_is_empty(&destination->write_queue);
         ++attempt)
    {
        require(wloopProcessEvents(env.loop, 0) >= 0, "queued splice dispatch failed");
    }
    if (kind == kWriteGracefulClose)
    {
        require(! wioExists(env.loop, destination_fds[0]), "graceful close did not finish after draining");
        requireClosed(destination_fds[0]);
    }
    else
    {
        require(wioExists(env.loop, destination_fds[0]), "splice retry unexpectedly closed its destination");
        observeSpliceDrain(destination);
    }
    char         received[64];
    const size_t expected_bytes = strlen(expected);
    if (expected_bytes != 0)
    {
        require(recv(destination_fds[1], received, sizeof(received), MSG_DONTWAIT) == (ssize_t) expected_bytes &&
                    memoryEqual(received, expected, expected_bytes),
                "splice send changed prefix/body bytes or mixed FIFO ordering");
        require(callbacks > 0, "splice write never delivered a progress callback");
    }
    else
    {
        require(callbacks == 0, "empty splice write reported progress");
        require(observed_send_count == 0 && observed_splice_count == 0, "empty splice write attempted socket I/O");
    }
    observe_write_flags = false;
    require(observed_send_count >= (prefix[0] != '\0'), "prefix never reached send");
    if (kind == kWriteMixedQueue)
        require(observed_send_count == 3, "mixed queue did not send prefix, ordinary buffer, prefix");
    for (unsigned int i = 0; i < observed_send_count; ++i)
    {
        const bool more = body[0] != '\0';
        require(((observed_send_flags[i] & MSG_MORE) != 0) == more,
                "TCP must hint MORE for a following pipe body or later queued bytes, including retries");
        require((observed_send_flags[i] & MSG_NOSIGNAL) != 0, "TCP send lost SIGPIPE suppression");
    }
    if (kind == kWriteMixedQueue)
        require(observed_splice_count == 3, "mixed queue did not retry its first body and send its last body");
    for (unsigned int i = 0; i < observed_splice_count; ++i)
    {
        const bool more = kind == kWriteMixedQueue && i == 1;
        require(((observed_splice_flags[i] & SPLICE_F_MORE) != 0) == more,
                "TCP pipe body must hint MORE only when later bytes are queued");
        require((observed_splice_flags[i] & SPLICE_F_NONBLOCK) != 0, "TCP pipe body lost nonblocking splice");
    }
    requireClosed(source_fds[0]);
    if (kind != kWriteGracefulClose)
        wioClose(destination);
    close(source_fds[1]);
    close(destination_fds[1]);
    write_test_fd = -1;
    send_limit = splice_limit = SIZE_MAX;
    require(send_error == 0 && splice_error == 0, "write fixture did not reach its injected error");
    teardown(&env);
}

static void testImmediateWriteHint(bool splice_input)
{
    for (unsigned int retry = 0; retry < 4; ++retry)
    {
        test_env_t env;
        setup(&env);
        bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
        int     source_fds[2], destination_fds[2];
        wio_t  *source      = socketIO(&env, source_fds);
        wio_t  *destination = socketIO(&env, destination_fds);
        sbuf_t *buf;
        if (splice_input)
        {
            require(wioEnableSplice(source) == 0, "failed to enable immediate splice hint fixture");
            buf = makeSpliceWriteBuffer(&env, source, source_fds[1], "123456789", "HEAD");
        }
        else
        {
            buf = bufferpoolGetSmallBuffer(env.buffers);
            sbufSetLength(buf, 4);
            sbufWrite(buf, "HEAD", 4);
        }
        write_test_fd   = destination_fds[0];
        const int error = retry == 1 ? EAGAIN : retry == 2 ? EINTR : 0;
        if (splice_input)
        {
            splice_error = error;
            splice_limit = retry == 3 ? 3 : SIZE_MAX;
        }
        else
        {
            send_error = error;
            send_limit = retry == 3 ? 2 : SIZE_MAX;
        }
        const int length    = (int) sbufGetLength(buf);
        const int progress  = error != 0 ? (splice_input ? 4 : 0) : retry == 3 ? (splice_input ? 7 : 2) : length;
        observed_send_count = observed_splice_count = 0;
        observe_write_flags                         = true;
        require(wioWriteWithHint(destination, buf, true) == progress, "hinted write returned incorrect progress");
        require(wioGetWriteBufSize(destination) == (uint32_t) (length - progress),
                "hint changed queued byte accounting");
        send_limit = splice_limit = SIZE_MAX;
        for (unsigned int attempt = 0; attempt < 16 && ! write_queue_is_empty(&destination->write_queue); ++attempt)
            require(wloopProcessEvents(env.loop, 0) >= 0, "hinted remainder dispatch failed");
        require(wioCheckWriteComplete(destination), "hinted remainder did not drain");
        sbuf_t *last = bufferpoolGetSmallBuffer(env.buffers);
        sbufSetLength(last, 6);
        sbufWrite(last, "|LAST|", 6);
        require(wioWrite(destination, last) == 6, "last unhinted write failed");
        observe_write_flags = false;
        for (unsigned int i = 0; i < observed_send_count; ++i)
        {
            require(((observed_send_flags[i] & MSG_MORE) != 0) == (i == 0),
                    "caller send hint was lost or persisted across a retry/later write");
            require((observed_send_flags[i] & MSG_NOSIGNAL) != 0, "hinted send lost SIGPIPE suppression");
        }
        for (unsigned int i = 0; i < observed_splice_count; ++i)
        {
            require(((observed_splice_flags[i] & SPLICE_F_MORE) != 0) == (i == 0),
                    "caller splice hint was lost or persisted across a retry");
            require((observed_splice_flags[i] & SPLICE_F_NONBLOCK) != 0, "hinted splice became blocking");
        }
        char        received[32];
        const char *expected = splice_input ? "HEAD123456789|LAST|" : "HEAD|LAST|";
        require(recv(destination_fds[1], received, sizeof(received), MSG_DONTWAIT) == (ssize_t) strlen(expected) &&
                    memoryEqual(received, expected, strlen(expected)),
                "write hints changed delivered bytes");
        wioClose(source);
        wioClose(destination);
        close(source_fds[1]);
        close(destination_fds[1]);
        write_test_fd = -1;
        require(send_error == 0 && splice_error == 0, "hint fixture did not reach its injected error");
        teardown(&env);
    }
}

static void testSpliceReads(void)
{
    runSpliceCase(kSpliceConvertPipe, 4096, 4097);
    runSpliceCase(kSpliceConvertPipe, 2 * LARGE_BUFFER_SIZE_RAM_HIGH, LARGE_BUFFER_SIZE_RAM_HIGH + 17);
    runSpliceCase(kSpliceConvertPipe, 4096, 9);
    runSpliceCase(kSplicePartialPipe, 4096, 9);
    runSpliceCase(kSpliceRetainPipe, 4096, 9);
    runSpliceCase(kSpliceRetainPartial, 4096, 9);
    runSpliceCase(kSpliceCloseBeforeRecycle, 4096, 9);
    runSpliceCase(kSpliceCloseAfterRecycle, 4096, 9);
    runSpliceCase(kSpliceForwardWrite, 4096, 9);
    runSpliceCase(kSpliceDisabled, 4096, 9);
    runSpliceCase(kSpliceDisabled, 4096, 9000);
    runSpliceCase(kSpliceDroppedPayload, 4096, 9);
    runSpliceCase(kSpliceDirectRecycleEmpty, 4096, 9);
    runSpliceCase(kSpliceRecycleUnused, 4096, 9);
    runSpliceCase(kSpliceWriteError, 4096, 9);
    runSpliceCase(kSpliceWriteCloseQueue, 4096, 9);
    runSpliceCase(kSpliceWriteClosed, 4096, 9);

    const struct
    {
        splice_case_t kind;
        const char   *diagnostic;
    } failures[] = {
        {kSpliceSmallDestination, "destination too small"},
        {kSplicePartialRange, "requested bytes or prefix exceed source length"},
        {kSplicePartialCapacity, "destination has insufficient append space"},
#if BUFFER_POOL_DEBUG == 1
        {kSpliceResidualPipe, "splice payload and pipe must be empty"},
#endif
        {kSpliceShortPipe, "incomplete read from pipe (requested=10, consumed=9, result=-1"},
        {kSpliceShortPartial, "incomplete read from pipe (requested=10, consumed=9, result=-1"},
        {kSpliceEOFPipe, "incomplete read from pipe (requested=10, consumed=9, result=0"},
        {kSpliceEOFPartial, "incomplete read from pipe (requested=10, consumed=9, result=0"},
        {kSpliceFailedRead, "incomplete read from pipe (requested=9, consumed=0, result=-1"},
        {kSpliceFailedPartial, "incomplete read from pipe (requested=9, consumed=2, result=-1"},
        {kSpliceInvalidFlags, "requires kSbufFlagSplice"},
        {kSpliceWriteRawIP, "splice buffers require a TCP or UDP destination"},
    };
    for (size_t i = 0; i < ARRAY_SIZE(failures); ++i)
    {
        int output[2];
        require(pipe(output) == 0, "failed to create fatal-diagnostic pipe");
        pid_t child = fork();
        require(child >= 0, "failed to fork splice fatal-path test");
        if (child == 0)
        {
            close(output[0]);
            require(dup2(output[1], STDERR_FILENO) == STDERR_FILENO, "failed to redirect fatal diagnostic");
            close(output[1]);
            require(createInternalLogger(NULL, true) != NULL, "failed to create fatal-path logger");
            runSpliceCase(failures[i].kind, 4096, 9);
            _Exit(66);
        }
        close(output[1]);
        char    diagnostic[4096];
        size_t  used = 0;
        ssize_t count;
        while (used < sizeof(diagnostic) - 1 &&
               (count = read(output[0], diagnostic + used, sizeof(diagnostic) - 1 - used)) != 0)
        {
            if (count < 0 && errno == EINTR)
            {
                continue;
            }
            require(count > 0, "failed to read fatal diagnostic");
            used += (size_t) count;
        }
        diagnostic[used] = '\0';
        close(output[0]);
        int status;
        require(waitpid(child, &status, 0) == child, "failed to join splice fatal-path child");
        if (! WIFEXITED(status) || WEXITSTATUS(status) != 1 || strstr(diagnostic, failures[i].diagnostic) == NULL)
        {
            fprintf(stderr,
                    "splice fatal case %d: expected '%s', status=%d, got: %s\n",
                    (int) failures[i].kind,
                    failures[i].diagnostic,
                    status,
                    diagnostic);
            exit(1);
        }
    }
}
#endif

// Even the full large tier fits in one write to an empty Unix socket with a minimal send buffer.
enum
{
    kReadTestSmall  = 256,
    kReadTestMedium = 512,
    kReadTestLarge  = 1024
};

typedef struct ordinary_read_probe_s
{
    buffer_pool_t *pool;
    uint32_t       expected_capacity;
    uint32_t       expected_length;
    uint32_t       received;
    unsigned int   calls;
    bool           expect_splice;
} ordinary_read_probe_t;

static void ordinaryTierRead(wio_t *io, sbuf_t *buf)
{
    ordinary_read_probe_t *probe = weventGetUserdata(io);
    require(sbufIsSplice(buf) == probe->expect_splice, "TCP receive changed its expected representation");
    require(sbufGetLength(buf) == probe->expected_length &&
                sbufGetHeadroom(buf) >= bufferpoolGetLargeBufferPadding(probe->pool),
            "TCP receive changed its payload length or reserved padding");
    if (probe->expect_splice)
        buf = sbufSpliceMaterializeToBuffer(buf, bufferpoolGetLargeBuffer(probe->pool), probe->pool);
    else
        require(buf->flags == 0 && sbufGetTotalCapacityNoPadding(buf) == probe->expected_capacity,
                "ordinary TCP read used an unexpected allocation tier");
    const uint8_t *payload = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < sbufGetLength(buf); ++i)
        require(payload[i] == (uint8_t) (probe->received + i), "ordinary TCP read corrupted payload order");
    probe->received += sbufGetLength(buf);
    ++probe->calls;
    bufferpoolReuseBuffer(probe->pool, buf);
}

static void ordinaryReadStep(test_env_t *env, int peer, ordinary_read_probe_t *probe, uint32_t length,
                             uint32_t capacity)
{
    uint8_t payload[kReadTestLarge];
    require(length > 0 && length <= sizeof(payload), "invalid adaptive receive fixture payload");
    for (uint32_t i = 0; i < length; ++i)
        payload[i] = (uint8_t) (probe->received + i);
    probe->expected_capacity = capacity;
    probe->expected_length   = length;
    const unsigned int calls = probe->calls;
    require(send(peer, payload, length, MSG_DONTWAIT) == (ssize_t) length, "failed to supply adaptive TCP input");
    require(wloopProcessEvents(env->loop, 0) >= 0 && probe->calls == calls + 1,
            "adaptive TCP receive did not deliver its queued payload");
}

static void requireCleanReadEOF(wio_t *io)
{
    require(wioHasReadEOF(io) && wioGetError(io) == 0, "clean stream EOF was not retained through close");
}

static void testOrdinaryReadTiers(void)
{
    test_env_t env;
    setupWithBufferSizes(&env, kReadTestLarge, kReadTestMedium, kReadTestSmall);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int                   sockets[2];
    wio_t                *io    = socketIO(&env, sockets);
    ordinary_read_probe_t probe = {.pool = env.buffers};
    weventSetUserData(io, &probe);
    wioSetCallBackRead(io, ordinaryTierRead);
    require(wioRead(io) == 0, "failed to start ordinary TCP reads");
    read_test_fd        = sockets[0];
    socket_read_queries = 0;

    // Transient readiness must not promote or query queued bytes.
    io->revents = WW_READ;
    EVENT_PENDING(io);
    require(wloopProcessEvents(env.loop, 0) >= 0 && probe.calls == 0 && wioExists(env.loop, sockets[0]),
            "empty TCP receive fabricated payload or closed a live socket");
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestSmall - 1, kReadTestSmall);
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestSmall, kReadTestSmall);
    ordinaryReadStep(&env, sockets[1], &probe, 1, kReadTestMedium);
    require(wioReadStop(io) == 0 && wioRead(io) == 0, "failed to restart an adaptive TCP read");
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestMedium, kReadTestMedium);
    ordinaryReadStep(&env, sockets[1], &probe, 1, kReadTestLarge);
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestLarge, kReadTestLarge);
    ordinaryReadStep(&env, sockets[1], &probe, 1, kReadTestLarge);

    // A second socket on the same loop starts independently at the small tier.
    int                   other_sockets[2];
    wio_t                *other       = socketIO(&env, other_sockets);
    ordinary_read_probe_t other_probe = {.pool = env.buffers};
    weventSetUserData(other, &other_probe);
    wioSetCallBackRead(other, ordinaryTierRead);
    require(wioRead(other) == 0, "failed to start an independent TCP read");
    ordinaryReadStep(&env, other_sockets[1], &other_probe, 1, kReadTestSmall);

    const uint32_t id = wioGetID(io);
    wioSetCallBackClose(io, requireCleanReadEOF);
    close(sockets[1]);
    require(wloopProcessEvents(env.loop, 0) >= 0 && ! wioExists(env.loop, sockets[0]),
            "adaptive TCP receive did not handle EOF");
    require(socket_read_queries == 0, "ordinary TCP payload or EOF read queried socket availability");

    // Re-adopting the exact descriptor slot must reset the old large tier.
    require(dup2(other_sockets[0], sockets[0]) == sockets[0], "failed to reuse the adaptive TCP descriptor");
    wio_t *reused = wioGet(env.loop, sockets[0]);
    require(reused != NULL && wioGetID(reused) != id, "adaptive receive fixture did not get a fresh generation");
    require(wioReadStop(other) == 0, "failed to stop the duplicate TCP reader");
    weventSetUserData(reused, &other_probe);
    wioSetCallBackRead(reused, ordinaryTierRead);
    require(wioRead(reused) == 0, "failed to start the reused TCP reader");
    ordinaryReadStep(&env, other_sockets[1], &other_probe, 1, kReadTestSmall);
    wioClose(reused);
    wioClose(other);
    close(other_sockets[1]);
    read_test_fd = -1;
    teardown(&env);
}

#if WW_HAVE_SPLICE
static void testAdaptiveReadSpliceIsolation(void)
{
    test_env_t env;
    setupWithBufferSizes(&env, kReadTestLarge, kReadTestMedium, kReadTestSmall);
    bufferpoolUpdateAllocationPaddings(env.buffers, 64, 64, 64, 64);
    int                   sockets[2];
    wio_t                *io    = socketIO(&env, sockets);
    ordinary_read_probe_t probe = {.pool = env.buffers};
    weventSetUserData(io, &probe);
    wioSetCallBackRead(io, ordinaryTierRead);
    require(wioRead(io) == 0, "failed to start adaptive splice-isolation reads");
    read_test_fd = sockets[0];
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestSmall, kReadTestSmall);
    require(wioEnableSplice(io) == 0, "failed to enable splice after receive promotion");
    probe.expect_splice = true;
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestMedium, 0);
    require(splice_read_requested == kReadTestLarge, "adaptive tier changed the independent splice read limit");

    // A full large-buffer fallback must neither use nor advance the ordinary tier.
    probe.expect_splice = false;
    splice_read_error   = EAGAIN;
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestLarge, kReadTestLarge);
    require(splice_read_error == 0 && wioIsSpliceEnabled(io), "splice fallback changed the selected read mode");
    sbuf_t *held[16];
    for (size_t i = 0; i < ARRAY_SIZE(held); ++i)
    {
        held[i] = bufferpoolGetSpliceBuffer(env.buffers);
        require(held[i] != NULL, "failed to exhaust splice inventory for adaptive reads");
    }
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestLarge, kReadTestLarge);
    for (size_t i = 0; i < ARRAY_SIZE(held); ++i)
        bufferpoolReuseBuffer(env.buffers, held[i]);
    wioDisableSplice(io);
    ordinaryReadStep(&env, sockets[1], &probe, 1, kReadTestMedium);
    ordinaryReadStep(&env, sockets[1], &probe, kReadTestMedium, kReadTestMedium);
    wioClose(io);
    close(sockets[1]);
    read_test_fd = -1;
    teardown(&env);
}
#endif

static unsigned int eof_close_calls;
static unsigned int eof_notification_calls;
static unsigned int drain_read_calls;

static void observeDrainRead(wio_t *io, sbuf_t *buf)
{
    require(sbufGetLength(buf) == 1 && sbufReadUI8(buf) == 'r', "draining reader received the wrong input");
    ++drain_read_calls;
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
}

static void refusedDrainRead(wio_t *io, sbuf_t *buf)
{
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    require(false, "a refused reader received input during graceful drain");
}

static void refusedDrainConnection(wio_t *io)
{
    discard io;
    require(false, "a refused accept or connect callback ran during graceful drain");
}

static void observeEOFClose(wio_t *io)
{
    ++eof_close_calls;
    requireCleanReadEOF(io);
    require(wioClose(io) == 0, "close callback could not repeat the terminal request");
    require(wioGetFD(io) >= 0 && fcntl(wioGetFD(io), F_GETFD) >= 0, "EOF close callback lost its live descriptor");
    require(wioGetWriteBufSize(io) == 0, "EOF close callback retained queued output");
    require(wioHasPeerWriteShutdown(io) == peer_shutdown_result, "EOF close lost its cached peer shutdown result");
}

static void observeAttachedEOF(wio_t *io)
{
    require(eof_notification_calls++ == 0 && wioIsOpened(io) && ! wioIsDraining(io) && wioHasReadEOF(io) &&
                io->read_eof_cb == NULL && wioHasPeerWriteShutdown(io) == peer_shutdown_result,
            "attached EOF did not preserve the open socket or diagnostic state");
    require((wioGetEvents(io) & WW_READ) == 0 && wioRead(io) != 0 && wioPauseTcpReadWatchingEOF(io) != 0 &&
                (wioGetEvents(io) & WW_READ) == 0,
            "an EOF callback could restart reads");
}

static void testQueuedWriteOnEOF(bool detect_shutdown, bool peer_half_closed, int diagnostic_error,
                                 bool close_before_eof, bool adapter)
{
    test_env_t env;
    setup(&env);
    require(wloopPrepareWakeup(env.loop), "could not reserve the wake reader before EOF descriptor reuse");
    int       sockets[2];
    wio_t    *io            = socketIO(&env, sockets);
    const int send_capacity = 4096;
    if (! controlled_eof)
        require(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &send_capacity, sizeof(send_capacity)) == 0,
                "failed to bound EOF fixture send buffer");
    peer_shutdown_test_io           = io;
    peer_shutdown_detection_enabled = detect_shutdown;
    peer_shutdown_result            = peer_half_closed;
    peer_shutdown_error             = diagnostic_error;
    peer_shutdown_queries           = 0;
    wioSetPeerWriteShutdownDetection(io, detect_shutdown);
    if (adapter)
        wioSetCallBackReadEOF(io, observeAttachedEOF);
    wioSetCallBackClose(io, observeEOFClose);
    eof_notification_calls = 0;
    eof_close_calls  = 0;
    drain_read_calls = 0;
    require(wRead(env.loop, sockets[0], observeDrainRead) == io, "failed to watch EOF fixture");

    char   filler[4096];
    size_t filled = 0;
    memset(filler, 'f', sizeof(filler));
    stall_output = controlled_eof;
    while (! controlled_eof)
    {
        ssize_t sent = send(sockets[0], filler, sizeof(filler), MSG_DONTWAIT);
        if (sent < 0)
        {
            require(errno == EAGAIN && filled != 0, "failed to create EOF fixture backpressure");
            break;
        }
        require(sent > 0 && filled < 1024 * 1024, "EOF fixture send buffer did not fill");
        filled += (size_t) sent;
    }

    static const char sentinel[] = "queued after EOF";
    sbuf_t           *queued     = bufferpoolGetSmallBuffer(env.buffers);
    sbufWrite(queued, sentinel, sizeof(sentinel));
    sbufSetLength(queued, sizeof(sentinel));
    require(wioWrite(io, queued) == 0 && wioGetWriteBufSize(io) == sizeof(sentinel),
            "EOF fixture output was not queued");
    const uint32_t id = wioGetID(io);
    uint64_t       flush_deadline = 0;
    if (close_before_eof)
    {
        wioSetCallBackAccept(io, unexpectedPendingRead);
        wioSetCallBackConnect(io, unexpectedPendingRead);
        if (adapter)
        {
            require(wioTryStartCloseDrain(io), "checked handoff refused pending healthy output");
            wioSetCallBackReadEOF(io, NULL);
        }
        else
            wioCloseAfterDrain(io);
        require(wioExists(env.loop, sockets[0]) && wioIsDraining(io), "local close did not start a graceful drain");
        wtimer_t *timer = io->close_timer;
        require(timer != NULL, "graceful drain did not arm its timer");
        const uint64_t deadline = timer->next_timeout;
        flush_deadline          = deadline;
        wioCloseAfterDrain(io);
        require(wioExists(env.loop, sockets[0]) && io->close_timer == timer && timer->next_timeout == deadline &&
                    wioIsOpened(io),
                "repeated close discarded accepted output or moved the original deadline");

        // The existing reader can still receive input while queued output keeps the socket open.
        require(wRead(env.loop, sockets[0], refusedDrainRead) == NULL && wioGetCallBackRead(io) == observeDrainRead,
                "read registration during drain succeeded or replaced the original reader");
        require(waccept(env.loop, sockets[0], refusedDrainConnection) == NULL &&
                    wioGetCallBackAccept(io) == unexpectedPendingRead,
                "accept registration during drain succeeded or replaced the original callback");
        require(wconnect(env.loop, sockets[0], refusedDrainConnection) == NULL &&
                    wioGetCallBackConnect(io) == unexpectedPendingRead,
                "connect registration during drain succeeded or replaced the original callback");
        require(write(sockets[1], "r", 1) == 1 && wloopProcessEvents(env.loop, 0) >= 0 && drain_read_calls == 1,
                "the original reader did not receive exactly one byte during graceful drain");
        require(wioExists(env.loop, sockets[0]) && wioIsOpened(io) && io->close_timer == timer &&
                    timer->next_timeout == deadline && wioGetWriteBufSize(io) == sizeof(sentinel),
                "refused registrations disturbed the output drain or its deadline");
    }
    if (controlled_eof)
    {
        // Inject the exact owner notification while every write is stalled.
        // The normal descriptor suite also exercises kernel FIN readiness.
        wloopEnterOperation();
        wioHandleReadEOF(io);
        wloopLeaveOperation(env.loop);
    }
    else
        require(shutdown(sockets[1], SHUT_WR) == 0, "failed to send fixture EOF");
    require(wloopProcessEvents(env.loop, 0) >= 0 && peer_shutdown_queries == (detect_shutdown ? 1U : 0U),
            "fixture EOF was not dispatched or ignored its diagnostic opt-in");
    if (adapter)
    {
        require(wioExists(env.loop, sockets[0]) && wioHasReadEOF(io) && wioIsDraining(io) == close_before_eof &&
                    wioHasPeerWriteShutdown(io) == peer_half_closed && wioGetWriteBufSize(io) == sizeof(sentinel) &&
                    eof_notification_calls == (unsigned int) ! close_before_eof,
                "EOF released an attached socket or discarded opted-in output");
        if (close_before_eof)
            require(io->close_timer->next_timeout == flush_deadline, "EOF restarted the independent deadline");
        else
        {
            require(wloopProcessEvents(env.loop, 0) >= 0 && eof_notification_calls == 1 && ! wioIsDraining(io),
                    "attached EOF repeated or began an automatic flush");
            require(wioTryStartCloseDrain(io), "checked drain lost the last output after EOF");
        }
    }
    else if (peer_half_closed)
    {
        require(! wioExists(env.loop, sockets[0]) && eof_close_calls == 1,
                "confirmed peer shutdown waited for queued writes");
    }
    else
    {
        require(wioExists(env.loop, sockets[0]) && wioIsDraining(io) && wioHasReadEOF(io) &&
                    ! wioHasPeerWriteShutdown(io) && eof_close_calls == 0 && wioGetWriteBufSize(io) == sizeof(sentinel),
                "unconfirmed peer shutdown discarded queued writes");
        require(wloopProcessEvents(env.loop, 0) >= 0 && wioExists(env.loop, sockets[0]) && wioIsDraining(io) &&
                    eof_close_calls == 0 && wioGetWriteBufSize(io) == sizeof(sentinel),
                "repeated dispatch after EOF interrupted the output drain");
    }

    stall_output    = false;
    size_t received = 0;
    while (received < filled)
    {
        ssize_t count = recv(sockets[1], filler, min(sizeof(filler), filled - received), MSG_DONTWAIT);
        require(count > 0, "EOF fixture lost already-sent bytes");
        for (ssize_t i = 0; i < count; ++i)
            require(filler[i] == 'f', "queued output overtook existing socket bytes");
        received += (size_t) count;
    }
    if (! peer_half_closed || adapter)
    {
        require(wloopProcessEvents(env.loop, 0) >= 0 && ! wioExists(env.loop, sockets[0]) && eof_close_calls == 1,
                "unconfirmed peer shutdown did not finish after its queue drained");
        require(recv(sockets[1], filler, sizeof(filler), MSG_DONTWAIT) == sizeof(sentinel) &&
                    memcmp(filler, sentinel, sizeof(sentinel)) == 0,
                "unconfirmed peer shutdown changed queued output");
    }
    require(recv(sockets[1], filler, sizeof(filler), MSG_DONTWAIT) == 0,
            "EOF fixture forwarded discarded output or failed to close");
    require(eof_close_calls == 1 && peer_shutdown_queries == (detect_shutdown ? 1U : 0U),
            "drained or repeated close re-queried peer shutdown");
    peer_shutdown_test_io = NULL;
    close(sockets[1]);
    wio_t *reused = socketIO(&env, sockets);
    require(wioGetID(reused) != id, "EOF fixture reused the previous WIO generation");
    require(! wioHasReadEOF(reused) && ! reused->preserve_output_on_eof && reused->read_eof_cb == NULL,
            "EOF registration or drain policy crossed WIO reuse");
    wioClose(reused);
    close(sockets[1]);
    teardown(&env);
}

static void testBufferQueueCharge(void)
{
    test_env_t env;
    setup(&env);
    buffer_queue_t queue;
    bufferqueueInitEmpty(&queue);
    require(bufferqueueGetCharge(&queue) == 0 && bufferqueueGetLength(&queue) == 0, "empty queue has stale accounting");
    sbuf_t *a     = sbufCreateWithPadding(97, 64);
    sbuf_t *b     = sbufCreateWithPadding(7, 32);
    sbuf_t *empty = sbufCreateWithPadding(47, 32);
    sbufSetLength(a, 3);
    sbufWrite(a, "abc", 3);
    sbufSetLength(b, 2);
    sbufWrite(b, "de", 2);
    const size_t charge = sbufGetQueueCharge(a) + sbufGetQueueCharge(b) + sbufGetQueueCharge(empty);
    a                   = bufferqueuePushBack(&queue, a);
    b                   = bufferqueuePushFront(&queue, b);
    empty               = bufferqueuePushBack(&queue, empty);
    require(bufferqueueGetCharge(&queue) == charge && bufferqueueGetLength(&queue) == 5 &&
                bufferqueueGetEntryCount(&queue) == 3,
            "queue charge did not include ordinary capacity, padding and empty entries");

    buffer_queue_t moved = queue;
    bufferqueueInitEmpty(&queue);
    require(bufferqueueGetCharge(&queue) == 0 && bufferqueueGetCharge(&moved) == charge &&
                bufferqueueGetLength(&moved) == 5,
            "whole-queue ownership transfer lost charge or left it in the source");
    bufferqueueConsumeFrontPrefix(&moved, 1);
    require(bufferqueueFront(&moved) == b && sbufGetLength(b) == 1 && sbufReadUI8(b) == 'e' &&
                bufferqueueGetLength(&moved) == 4 && bufferqueueGetEntryCount(&moved) == 3 &&
                bufferqueueGetCharge(&moved) == charge,
            "partial ordinary consumption moved the front or changed its allocation charge");
    const size_t b_charge = sbufGetQueueCharge(b);
    require(bufferqueuePopFront(&moved) == b && bufferqueueGetCharge(&moved) == charge - b_charge,
            "pop did not release the queued charge");
    b = bufferqueuePushBack(&moved, b);
    require(bufferqueueGetCharge(&moved) == charge && bufferqueueGetLength(&moved) == 4,
            "partial ordinary consumption changed retained capacity charge");
    require(bufferqueuePopFront(&moved) == a && memoryEqual(sbufGetRawPtr(a), "abc", 3), "queue lost first payload");
    bufferpoolReuseBuffer(env.buffers, a);
    require(bufferqueuePopFront(&moved) == empty && sbufGetLength(empty) == 0, "queue discarded empty entry");
    bufferpoolReuseBuffer(env.buffers, empty);
    require(bufferqueuePopFront(&moved) == b && sbufGetLength(b) == 1 && sbufReadUI8(b) == 'e',
            "queue changed reinserted payload order or content");
    bufferpoolReuseBuffer(env.buffers, b);
    require(bufferqueueGetCharge(&moved) == 0 && bufferqueueGetLength(&moved) == 0, "drained queue retained charge");
    bufferqueueDestroy(&moved);

    /* Exercise representability without allocating SIZE_MAX bytes. Failed
     * admission must precede the Debug replacement and leave caller ownership. */
    a = sbufCreateWithPadding(16, 32);
    sbufSetLength(a, 1);
    sbufWrite(a, "X", 1);
    for (unsigned int front = 0; front < 2; ++front)
    {
        for (unsigned int bytes = 0; bytes < 2; ++bytes)
        {
            queue.total_charge = bytes ? 0 : SIZE_MAX;
            queue.total_len    = bytes ? SIZE_MAX : 0;
            sbuf_t    *input   = a;
            const bool accepted =
                front ? bufferqueueTryPushFront(&queue, &input) : bufferqueueTryPushBack(&queue, &input);
            require(! accepted && input == a && bufferqueueGetEntryCount(&queue) == 0 && sbufReadUI8(a) == 'X' &&
                        bufferqueueGetCharge(&queue) == (bytes ? 0 : SIZE_MAX) &&
                        bufferqueueGetLength(&queue) == (bytes ? SIZE_MAX : 0),
                    "unrepresentable admission changed queue accounting or caller ownership");
        }
    }
    bufferqueueInitEmpty(&queue);
    a = bufferqueuePushBack(&queue, a);
#if WW_HAVE_SPLICE
    b = sbufCreateWithPadding(8, 32);
    for (unsigned int front = 0; front < 2; ++front)
    {
        sbuf_t *input         = b;
        fail_queue_allocation = true;
        const bool accepted = front ? bufferqueueTryPushFront(&queue, &input) : bufferqueueTryPushBack(&queue, &input);
        require(! accepted && ! fail_queue_allocation && input == b && bufferqueueFront(&queue) == a &&
                    bufferqueueGetCharge(&queue) == sbufGetQueueCharge(a) && bufferqueueGetLength(&queue) == 1,
                "failed ordinary insertion changed queue accounting or caller ownership");
    }
    bufferpoolReuseBuffer(env.buffers, b);
#endif
    bufferqueueDestroy(&queue);
    require(bufferqueueGetCharge(&queue) == 0 && bufferqueueGetLength(&queue) == 0 &&
                bufferqueueGetEntryCount(&queue) == 0,
            "nonempty queue destruction did not reset accounting");
    testWorkerUnbindWID();
    bufferqueueDestroy(&queue);
    testWorkerBindWID(0);
    teardown(&env);
}

static void testSharedBudget(void)
{
    test_env_t env;
    setup(&env);
    buffer_queue_t a, b;
    bufferqueueInitEmpty(&a);
    bufferqueueInitEmpty(&b);
    sbuf_t *input = sbufCreateWithPadding(64, 32);
    sbufSetLength(input, 2);
    sbufWrite(input, "ab", 2);
    const size_t    charge = sbufGetQueueCharge(input);
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {0, 0});
    bufferqueueAttachBudget(&a, &budget);
    require(a.budget == &budget && budget.used.bytes == 0 && budget.used.charge == 0,
            "empty required attachment rejected or charged a zero budget");
    bufferqueueDestroy(&a);
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {2, charge});
    bufferqueueAttachBudget(&a, &budget);
    require(bufferqueueTryPushBack(&a, &input), "exact admission");
    bufferqueueAttachBudget(&b, &budget);
    require(a.budget == &budget && b.budget == &budget && budget.used.bytes == 2 && budget.used.charge == charge,
            "empty required attachment changed a full budget");
    sbuf_t *extra    = sbufCreate(1);
    sbuf_t *original = extra;
    require(! bufferqueueTryPushFront(&b, &extra) && extra == original, "shared refusal changed ownership");
    bufferqueueConsumeFrontPrefix(&a, 1);
    require(bufferqueueFront(&a) == input && sbufReadUI8(input) == 'b' && sbufGetLength(input) == 1 &&
                bufferqueueGetEntryCount(&a) == 1 && bufferqueueGetLength(&a) == 1 &&
                bufferqueueGetCharge(&a) == charge && budget.used.bytes == 1 && budget.used.charge == charge,
            "a queued suffix must retain its entry and charge but release the consumed bytes");
    buffer_budget_reservation_t active = {0};
    input                              = bufferqueuePopFrontReserved(&a, &active);
    require(active.cost.bytes == 1 && active.cost.charge == charge && budget.used.charge == charge &&
                bufferqueueGetEntryCount(&a) == 0 && ! bufferqueueGetLength(&a) && ! bufferqueueGetCharge(&a),
            "reserved pop lost the suffix cost");
    require(! bufferqueueTryPushBack(&b, &extra), "active allowance disappeared");
    bufferbudgetReservationRelease(&active);
    bufferbudgetAssertEmpty(&budget);
    require(bufferqueueTryPushBack(&b, &input), "suffix admission failed after reservation release");
    bufferqueueDestroy(&a);
    require(budget.used.charge == charge, "sibling destruction erased usage");
    buffer_queue_t moved = b;
    bufferqueueInitEmpty(&b);
    bufferqueueDestroy(&b);
    require(moved.budget == &budget && budget.used.charge == charge && bufferqueueGetEntryCount(&moved) == 1,
            "move lost binding");
    bufferqueueDestroy(&moved);
    bufferbudgetAssertEmpty(&budget);
    require(moved.budget == NULL, "destroy retained binding");
    sbufSetLength(extra, 1);
    require(bufferqueueTryPushBack(&b, &extra), "unbound insertion");
    bufferqueueAttachBudget(&b, &budget);
    require(b.budget == &budget && budget.used.bytes == bufferqueueGetLength(&b) &&
                budget.used.charge == bufferqueueGetCharge(&b) && bufferqueueFront(&b) == extra,
            "required populated attachment changed ownership or charged incorrectly");
    buffer_queue_t refused = bufferqueueCreate(1);
    extra                  = sbufCreate(1);
    require(bufferqueueTryPushBack(&refused, &extra), "unbound second insertion");
    require(! bufferqueueTryAttachBudget(&refused, &budget) && refused.budget == NULL &&
                budget.used.charge == bufferqueueGetCharge(&b) && bufferqueueGetEntryCount(&b) == 1,
            "populated attach ignored sibling");
    bufferqueueDestroy(&refused);
    bufferqueueDestroy(&b);
    bufferbudgetAssertEmpty(&budget);

    bufferbudgetInit(&budget, (buffer_budget_cost_t) {SIZE_MAX, 2 * charge});
    require(bufferqueueTryAttachBudget(&a, &budget) && bufferqueueTryAttachBudget(&b, &budget), "reattach");
    input = sbufCreateWithPadding(64, 32);
    extra = sbufCreate(1);
#if WW_HAVE_SPLICE
    for (unsigned front = 0; front < 2; ++front)
    {
        sbuf_t *before        = input;
        fail_queue_allocation = true;
        bool accepted         = front ? bufferqueueTryPushFront(&a, &input) : bufferqueueTryPushBack(&a, &input);
        require(! accepted && input == before && ! fail_queue_allocation && budget.used.charge == 0,
                "deque refusal leaked tentative acquisition");
    }
#endif
    require(bufferqueueTryPushBack(&a, &input) && bufferqueueTryPushBack(&b, &extra), "two sibling admission");
    const size_t sibling_charge = sbufGetQueueCharge(extra);
    bufferqueueDestroy(&a);
    require(budget.used.charge == sibling_charge && bufferqueueGetEntryCount(&b) == 1,
            "destroy erased nonempty sibling");
    bufferqueueDestroy(&b);
    bufferbudgetAssertEmpty(&budget);
    teardown(&env);
}

static void testBudgetRebinding(void)
{
    test_env_t env;
    setup(&env);
    buffer_queue_t queue, sibling;
    bufferqueueInitEmpty(&queue);
    bufferqueueInitEmpty(&sibling);
    buffer_budget_t source, destination;
    bufferbudgetInit(&source, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    require(bufferqueueTryAttachBudget(&queue, &source) && bufferqueueTryAttachBudget(&sibling, &source),
            "rebind source attachment failed");
    sbuf_t *held = sbufCreate(1);
    sbufSetLength(held, 1);
    held                               = bufferqueuePushBack(&queue, held);
    buffer_budget_reservation_t active = {0};
    require(bufferqueuePopFrontReserved(&queue, &active) == held, "rebind reservation lost buffer identity");
    sbuf_t *first = sbufCreateWithPadding(64, 32), *second = sbufCreate(3);
    sbufSetLength(first, 2);
    sbufWrite(first, "ab", 2);
    sbufSetLength(second, 3);
    sbufWrite(second, "cde", 3);
    const uintptr_t first_address = (uintptr_t) first;
    first                         = bufferqueuePushBack(&queue, first);
    second                        = bufferqueuePushBack(&queue, second);
#ifdef DEBUG
    require((uintptr_t) first != first_address, "ordinary Debug insertion stopped replacing allocations");
#else
    require((uintptr_t) first == first_address, "ordinary Release insertion replaced its allocation");
#endif
    sbuf_t                    *sibling_buffer = bufferqueuePushBack(&sibling, sbufCreate(1));
    const buffer_budget_cost_t queued         = {5, sbufGetQueueCharge(first) + sbufGetQueueCharge(second)};
    const buffer_budget_cost_t original_usage = bufferbudgetGetUsage(&source);
    for (unsigned dimension = 0; dimension < 2; ++dimension)
    {
        buffer_budget_cost_t limits = {queued.bytes + 1, queued.charge + 1};
        if (dimension == 0)
            --limits.bytes;
        else
            --limits.charge;
        bufferbudgetInit(&destination, limits);
        require(bufferbudgetTryAcquire(&destination, (buffer_budget_cost_t) {1, 1}), "rebind refusal setup failed");
        require(! bufferqueueTryRebindBudget(&queue, &destination) && queue.budget == &source &&
                    source.used.bytes == original_usage.bytes && source.used.charge == original_usage.charge &&
                    destination.used.bytes == 1 && destination.used.charge == 1 && bufferqueueFront(&queue) == first &&
                    bufferqueueGetEntryCount(&queue) == 2 && bufferqueueGetLength(&queue) == queued.bytes &&
                    bufferqueueGetCharge(&queue) == queued.charge,
                "refused rebind changed a budget or queue ownership");
        bufferbudgetRelease(&destination, (buffer_budget_cost_t) {1, 1});
    }
    bufferbudgetInit(&destination, queued);
    require(bufferqueueTryRebindBudget(&queue, &destination) && queue.budget == &destination &&
                source.used.bytes == active.cost.bytes &&
                source.used.charge == active.cost.charge + sbufGetQueueCharge(sibling_buffer) &&
                active.budget == &source && sibling.budget == &source && bufferqueueGetEntryCount(&sibling) == 1 &&
                destination.used.bytes == queued.bytes && destination.used.charge == queued.charge,
            "rebind moved sibling or active reservation accounting");
    require(bufferqueueTryRebindBudget(&queue, &destination) && destination.used.bytes == queued.bytes &&
                destination.used.charge == queued.charge,
            "same-budget rebind readmitted or changed a full budget");
    require(bufferqueuePopFront(&queue) == first && memoryEqual(sbufGetRawPtr(first), "ab", 2) &&
                bufferqueueFront(&queue) == second && memoryEqual(sbufGetRawPtr(second), "cde", 3) &&
                destination.used.bytes == 3 && destination.used.charge == sbufGetQueueCharge(second) &&
                bufferqueueGetEntryCount(&queue) == 1 &&
                source.used.charge == active.cost.charge + sbufGetQueueCharge(sibling_buffer),
            "rebound pop changed FIFO, identity, payload or the source budget");
    bufferpoolReuseBuffer(env.buffers, first);
    bufferqueueDestroy(&queue);
    require(destination.used.bytes == 0 && destination.used.charge == 0 &&
                source.used.charge == active.cost.charge + sbufGetQueueCharge(sibling_buffer),
            "rebound destruction charged the former budget");
    bufferqueueDestroy(&sibling);
    require(source.used.bytes == active.cost.bytes && source.used.charge == active.cost.charge &&
                active.budget == &source,
            "rebound queue cleanup settled an outstanding reservation");
    bufferbudgetReservationRelease(&active);
    bufferpoolReuseBuffer(env.buffers, held);
    require(source.used.bytes == 0 && source.used.charge == 0,
            "original reservation did not settle its original budget");

    buffer_budget_t *former = memoryAllocate(sizeof(*former));
    bufferbudgetInit(former, (buffer_budget_cost_t) {0, 0});
    bufferbudgetInit(&destination, (buffer_budget_cost_t) {0, 0});
    require(bufferqueueTryAttachBudget(&queue, former) && bufferqueueTryRebindBudget(&queue, &destination) &&
                queue.budget == &destination,
            "empty rebind retained the former owner's address");
    memoryFree(former);
    testWorkerUnbindWID();
    bufferqueueDestroy(&queue);
    testWorkerBindWID(0);
    require(destination.used.bytes == 0 && destination.used.charge == 0, "empty rebound destruction changed usage");
    teardown(&env);
}

static void testBudgetReleaseUnderflow(void)
{
    for (unsigned dimension = 0; dimension < 2; ++dimension)
    {
        pid_t child = fork();
        require(child >= 0, "failed to fork budget underflow test");
        if (child == 0)
        {
            if (createInternalLogger(NULL, true) == NULL)
                _Exit(66);
            buffer_budget_t budget;
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {1, 1});
            if (! bufferbudgetTryAcquire(&budget, (buffer_budget_cost_t) {1, 1}))
                _Exit(66);
            buffer_budget_cost_t cost = {1, 1};
            if (dimension == 0)
                ++cost.bytes;
            else
                ++cost.charge;
            bufferbudgetRelease(&budget, cost);
            _Exit(67);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                "budget ownership underflow was not fatal");
    }
}

#if WW_HAVE_SPLICE
typedef struct splice_switch_probe_s
{
    unsigned calls;
    sbuf_t  *held;
} splice_switch_probe_t;

static void switchReadMode(wio_t *io, sbuf_t *buf)
{
    splice_switch_probe_t *probe = weventGetUserdata(io);
    const unsigned         step  = probe->calls++;
    require(step < 4 && sbufGetLength(buf) == 3 && sbufIsSplice(buf) == (step % 2 != 0),
            "read did not observe the selected representation");
    if (step == 1)
    {
        // Retain a private body across mode changes and subsequent reads.
        probe->held = buf;
        wioDisableSplice(io);
        return;
    }
    if (sbufIsSplice(buf))
        buf = sbufSpliceMaterializeToBuffer(buf, bufferpoolGetLargeBuffer(io->loop->bufpool), io->loop->bufpool);
    const char *expected[] = {"AAA", "BBB", "CCC", "DDD"};
    require(memoryEqual(sbufGetRawPtr(buf), expected[step], 3), "mode switch changed stream bytes");
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    if (step == 0)
        require(wioEnableSplice(io) == 0, "could not enable splice from an ordinary read callback");
    else if (step == 2)
    {
        wioReadStop(io);
        require(wioEnableSplice(io) == 0 && wioRead(io) == 0, "could not re-enable splice across read restart");
    }
    else
        wioDisableSplice(io);
}

static void testSpliceModeSwitch(void)
{
    test_env_t env;
    setup(&env);
    int                   sockets[2];
    wio_t                *io    = socketIO(&env, sockets);
    splice_switch_probe_t probe = {0};
    weventSetUserData(io, &probe);
    wioSetCallBackRead(io, switchReadMode);
    require(wioRead(io) == 0, "failed to start ordinary reads for mode switching");
    const char *bytes[] = {"AAA", "BBB", "CCC", "DDD"};
    for (unsigned step = 0; step < ARRAY_SIZE(bytes); ++step)
    {
        require(send(sockets[1], bytes[step], 3, 0) == 3, "failed to feed mode-switch input");
        for (unsigned attempt = 0; attempt < 32 && probe.calls == step; ++attempt)
            require(wloopProcessEvents(env.loop, 0) >= 0, "mode-switch dispatch failed");
        require(probe.calls == step + 1, "mode-switch input was not delivered");
    }
    require(! wioIsSpliceEnabled(io) && probe.held != NULL, "mode switch lost retained splice input");
    // The read preference must not change how a retained splice buffer is written.
    require(wioWrite(io, probe.held) == 3, "ordinary read mode rejected a splice write");
    char reply[3];
    require(recv(sockets[1], reply, sizeof(reply), MSG_DONTWAIT) == 3 && memoryEqual(reply, "BBB", 3),
            "retained body changed while switching modes");
    wioClose(io);
    close(sockets[1]);
    teardown(&env);
}
#endif

static void testEOFMatrix(void)
{
    for (unsigned adapter = 0; adapter < 2; ++adapter)
    {
        testQueuedWriteOnEOF(false, false, 0, false, adapter);
        testQueuedWriteOnEOF(true, false, EACCES, false, adapter);
        testQueuedWriteOnEOF(true, false, 0, false, adapter);
        testQueuedWriteOnEOF(true, true, 0, false, adapter);
        testQueuedWriteOnEOF(false, false, 0, true, adapter);
        testQueuedWriteOnEOF(true, true, 0, true, adapter);
    }
}

int main(int argc, char **argv)
{
    testCaseSet("wio_fd_test");
    if (argc == 2 && strcmp(argv[1], "--read-eof") == 0)
    {
        controlled_eof = true;
        testEOFMatrix();
        return 0;
    }
    require(argc == 1, "unexpected descriptor suite argument");
    testAdoptionDuringLoopDestroy();
    testBorrowedWatcher();
#if WW_HAVE_SPLICE
    testHighLevelAdoptionFailure();
#endif
    testCloseBatch();
    testCloseFromAcceptAndConnect();
    testConnectRefusal();
    testSocketTimerBoundaries();
    testCanceledSocketHandoff();
    testDeferredSocketOperations();
    testImmediateConnectFlushReuse();
    testSharedBudget();
    testBudgetRebinding();
    testBudgetReleaseUnderflow();
    testBufferQueueCharge();
    testOrdinaryReadTiers();
    testEOFMatrix();
    testPrimaryDescriptorZero();
    testPipeDescriptorZero();
    testPendingDescriptorReuse();
    testPendingDetachRejected();
    testInvalidReferences();
    testDetachedAccess();
    testTimedSocketHandoff();
#if WW_HAVE_SPLICE
    testAdaptiveReadSpliceIsolation();
    testSpliceModeSwitch();
    testDirectSpliceRead();
    testSpliceUrgentRead();
    testPipeCapacityLazyCreation();
    testSpliceReuseValidation();
    testPipeInventoryReuse();
    testSpliceReadCapacityPreference();
    testSpliceBufferQueue();
    testSpliceQueueCleanupAndRefusal();
    testSplicePipeFallback();
    testSpliceMaterializationRetries();
    testPrivateBodies();
    testPrivateCancellation();
    testSpliceReads();
    testImmediateWriteHint(false);
    testImmediateWriteHint(true);
    testSpliceReadConditions();
    testDeferredSpliceReads();
    for (splice_write_case_t kind = kWritePiped; kind <= kWriteSocketBackpressure; ++kind)
    {
        testSpliceWrite(kind);
    }
#endif
    test_env_t env;
    setup(&env);
    testOwnedDescriptor(&env);
    testNoClose(&env);
    testFileDescriptor(&env);
    testCloseCallback(&env, false);
    testCloseCallback(&env, true);
    testWriteCallbackResult(&env);
    teardown(&env);
    return 0;
}
