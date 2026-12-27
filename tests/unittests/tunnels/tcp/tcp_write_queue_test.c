/*
 * CTest: waterwall.tcp_write_queue_unit
 * A real socketpair with controlled connect results checks the WIO FIFO
 * before connect, during partial writes, at its limits and on close.
 * The tunnel fixtures exercise dispatch, Est and the actual Pause callbacks.
 */
#include "TcpAdapterCommon/adapter_io.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "splice_buffer.h"
#include "wloop_internal.h"

#include <sys/socket.h>
#include <unistd.h>

static twf_worker_env_t env;
static int              peer;
static int              connecting_fd = -1;
static bool             immediate;
static unsigned         connects;
static unsigned         closes;
static size_t           first_send;

int     __wrap_connect(int fd, const struct sockaddr *address, socklen_t address_len);
int     __wrap_getpeername(int fd, struct sockaddr *peer_addr, socklen_t *length);
ssize_t __wrap_send(int fd, const void *buf, size_t length, int flags);

int __wrap_getpeername(int fd, struct sockaddr *peer_addr, socklen_t *length)
{
    twfRequire(fd == connecting_fd && *length >= sizeof(sa_family_t), "unexpected peer query");
    peer_addr->sa_family = AF_UNIX;
    *length              = sizeof(sa_family_t);
    return 0;
}

int __wrap_connect(int fd, const struct sockaddr *address, socklen_t address_len)
{
    discard address;
    discard address_len;
    twfRequire(fd == connecting_fd, "unexpected connect");
    // The pair is already connected. WIO must defer writes until its own
    // notification even when the kernel completed synchronously.
    if (immediate)
        return 0;
    errno = EINPROGRESS;
    return -1;
}

ssize_t __wrap_send(int fd, const void *buf, size_t length, int flags)
{
    if (fd == connecting_fd && first_send != 0)
    {
        length     = min(length, first_send);
        first_send = 0;
    }
    discard flags;
    twfRequire(fd == connecting_fd, "unexpected FIFO descriptor");
    return write(fd, buf, length);
}

static void connected(wio_t *io)
{
    twfRequire(wioIsConnected(io) && io->connect_timer == NULL && connects++ == 0,
               "WIO did not publish connect once or retained the dial deadline");
}

static void closed(wio_t *io)
{
    twfRequire(wioIsClosed(io) && wioGetFD(io) == connecting_fd && closes++ == 0,
               "close did not identify the original connection exactly once");
    twfRequire(wioGetWriteBufSize(io) == 0 && wioGetWriteCharge(io) == 0 && write_queue_is_empty(&io->write_queue),
               "close retained pending writes");
}

static wio_t *openSocket(bool immediate_success)
{
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0, "socketpair failed");
    connecting_fd = sockets[0];
    peer          = sockets[1];
    immediate     = immediate_success;
    connects      = 0;
    closes        = 0;
    wio_t *io     = wioGet(env.loop, connecting_fd);
    twfRequire(wioIsOpened(io), "socket adoption failed");
    wioSetCallBackConnect(io, connected);
    wioSetCallBackClose(io, closed);
    twfRequire(wioConnect(io) == 0 && ! wioIsConnected(io), "connect completed inline");
    return io;
}

static sbuf_t *makeBuffer(size_t capacity, size_t bytes, char value)
{
    sbuf_t *buf = twfTrackAcquired(sbufCreate(capacity));
    memorySet(sbufGetMutablePtr(buf), value, bytes);
    sbufSetLength(buf, bytes);
    return buf;
}

static void requireUsage(wio_t *io, size_t bytes, size_t charge, size_t entries)
{
    twfRequire(wioGetWriteBufSize(io) == bytes && wioGetWriteCharge(io) == charge &&
                   (size_t) write_queue_size(&io->write_queue) == entries,
               "WIO pending bytes, storage or entry count diverged");
}

static void cleanup(wio_t *io)
{
    if (io != NULL)
    {
        requireUsage(io, 0, 0, 0);
        wioClose(io);
    }
    twfRequire(closes == 1 && ! wioExists(env.loop, connecting_fd), "socket did not settle");
    close(peer);
    twfRequireNoLeakedBuffers();
}

static void testConnectOutput(bool immediate_success, bool cancel)
{
    twfSetCase(cancel ? "cancel pre-connect output" : "serialize ordinary and private-pipe connecting output");
    wio_t  *io = openSocket(immediate_success);
    sbuf_t *a  = bufferpoolGetLargeBuffer(env.pool);
    sbufSetLength(a, 1);
    sbufWrite(a, "A", 1);
    const size_t a_charge = sbufGetQueueCharge(a);
    twfRequire(wioTryWriteTcp(io, a) == 0 && ! tcpAdapterWriteNeedsBlock(io, false),
               "one pooled byte was sent or paused while connecting");
#if WW_HAVE_SPLICE
    sbuf_t *b = bufferpoolGetSpliceBuffer(env.pool);
    twfRequire(b != NULL && write(sbufSpliceMetadata(b).pipefd[1], "BC", 2) == 2, "pipe setup failed");
    b->capacity = sbufGetInitialHeadroom(b) + 2;
    sbufSetLength(b, 2);
#else
    sbuf_t *b               = makeBuffer(2, 2, 'B');
    sbufGetMutablePtr(b)[1] = 'C';
#endif
    sbuf_t      *d      = makeBuffer(1, 1, 'D');
    const size_t charge = a_charge + sbufGetQueueCharge(b) + sbufGetQueueCharge(d);
    twfRequire(wioWrite(io, b) == 0 && wioTryWriteTcp(io, d) == 0, "connecting output bypassed an older write");
    requireUsage(io, 4, charge, 3);
    char wire[4];
    twfRequire(recv(peer, wire, sizeof(wire), MSG_DONTWAIT) < 0 && errno == EAGAIN,
               "pending connect leaked stream bytes to the socket");
    if (cancel)
    {
        wioClose(io);
        io = NULL;
    }
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(connects == (cancel ? 0U : 1U), "canceled or successful connection notified incorrectly");
    const ssize_t count = recv(peer, wire, sizeof(wire), MSG_DONTWAIT);
    twfRequire(cancel ? count == 0 : count == 4 && memoryEqual(wire, "ABCD", 4), "connecting FIFO changed wire bytes");
    cleanup(io);
}

static void testThresholds(void)
{
    twfSetCase("active remainder counts toward Pause, sent prefix does not");
    wio_t       *io     = openSocket(false);
    sbuf_t      *a      = makeBuffer(3000, 3000, 'A');
    const size_t charge = sbufGetQueueCharge(a);
    twfRequire(wioTryWriteTcp(io, a) == 0 && ! tcpAdapterWriteNeedsBlock(io, false),
               "sub-threshold connecting write triggered Pause");
    first_send = 1000;
    discard wloopProcessEvents(env.loop, 0);
    requireUsage(io, 2000, charge, 1);
    twfRequire(wioTryWriteTcp(io, makeBuffer(2095, 2095, 'B')) == 0 && ! tcpAdapterWriteNeedsBlock(io, false),
               "watermark counted already-written bytes");
    twfRequire(wioTryWriteTcp(io, makeBuffer(1, 1, 'C')) == 0 && tcpAdapterWriteNeedsBlock(io, false) &&
                   ! wioCheckWriteComplete(io),
               "write pressure missed the exact watermark or released prematurely");
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(! tcpAdapterWriteNeedsBlock(io, false), "empty socket still requests pressure");
    char wire[5096];
    twfRequire(recv(peer, wire, sizeof(wire), MSG_DONTWAIT) == sizeof(wire) && wire[2999] == 'A' && wire[3000] == 'B' &&
                   wire[5095] == 'C',
               "partial write disturbed the FIFO");
    cleanup(io);

    twfSetCase("capacity reaches the Pause watermark before logical bytes");
    io                  = openSocket(false);
    sbuf_t      *b      = makeBuffer(1, 1, 'B');
    const size_t a_size = kTcpWritePauseCharge - sbufGetQueueCharge(b) - sizeof(sbuf_t) - kSbufAllocationAlignment;
    twfRequire(wioTryWriteTcp(io, makeBuffer(a_size, 1, 'A')) == 0 && ! tcpAdapterWriteNeedsBlock(io, false),
               "capacity below the watermark triggered Pause");
    twfRequire(wioTryWriteTcp(io, b) == 0 && tcpAdapterWriteNeedsBlock(io, false),
               "capacity watermark did not trigger Pause");
    requireUsage(io, 2, kTcpWritePauseCharge, 2);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(! tcpAdapterWriteNeedsBlock(io, false), "capacity hold survived the last write");
    cleanup(io);
}

static void testLimitAndEmpty(void)
{
    twfSetCase("empty writes undergo admission and leave no stored entry");
    wio_t *io = openSocket(false);
    twfRequire(wioTryWriteTcp(io, makeBuffer(128, 0, 0)) == 0, "empty write refused");
    requireUsage(io, 0, 0, 0);
    const size_t capacity = MAX_WRITE_BUFSIZE - sizeof(sbuf_t) - kSbufAllocationAlignment;
    twfRequire(wioTryWriteTcp(io, makeBuffer(capacity, 1, 'A')) == 0, "exact charge refused");
    requireUsage(io, 1, MAX_WRITE_BUFSIZE, 1);
    twfRequire(wioTryWriteTcp(io, makeBuffer(0, 0, 0)) == kWioWriteOverflow,
               "oversized aggregate charge bypassed admission with an empty buffer");
    cleanup(io);

    io = openSocket(false);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(wioTryWriteTcp(io, makeBuffer(MAX_WRITE_BUFSIZE, 0, 0)) == kWioWriteOverflow,
               "oversized direct empty buffer bypassed admission");
    cleanup(io);
}

static void testActiveWriteLimit(bool overflow)
{
    twfSetCase("active write retains its full charge across partial sends and FIFO overflow");
    wio_t       *io = openSocket(false);
    discard      wloopProcessEvents(env.loop, 0);
    sbuf_t      *first         = makeBuffer(MAX_WRITE_BUFSIZE / 2, 3, 'A');
    const size_t active_charge = sbufGetQueueCharge(first);
    first_send                 = 1;
    twfRequire(wioTryWriteTcp(io, first) == 1, "failed to force a short direct write");
    requireUsage(io, 2, active_charge, 1);
    const size_t rest = MAX_WRITE_BUFSIZE - active_charge - sizeof(sbuf_t) - kSbufAllocationAlignment;
    twfRequire(wioTryWriteTcp(io, makeBuffer(rest, 2, 'B')) == 0, "exact active plus queued fit was refused");
    requireUsage(io, 4, MAX_WRITE_BUFSIZE, 2);
    first_send = 1;
    discard wloopProcessEvents(env.loop, 0);
    requireUsage(io, 3, MAX_WRITE_BUFSIZE, 2);
    if (overflow)
    {
        twfRequire(wioTryWriteTcp(io, makeBuffer(0, 0, 0)) == kWioWriteOverflow, "overflow accepted another entry");
        requireUsage(io, 1, active_charge, 1);
    }
    discard      wloopProcessEvents(env.loop, 0);
    char         wire[5];
    const size_t expected = overflow ? 3 : 5;
    twfRequire(recv(peer, wire, sizeof(wire), MSG_DONTWAIT) == (ssize_t) expected &&
                   memoryEqual(wire, "AAABB", expected),
               "partial sends changed the surviving output");
    cleanup(io);
}

static void appendDuringDrain(wio_t *io)
{
    if (wioGetWriteBufSize(io) != 1)
        return;
    wioSetCallBackWrite(io, NULL);
    // Only C remains. D and E wrap the ring before F forces it to grow.
    for (char c = 'D'; c <= 'F'; ++c)
        twfRequire(wioWrite(io, makeBuffer(1, 1, c)) == 0, "callback overtook the pending write");
}

static void testWrappedGrowth(void)
{
    twfSetCase("a completion grows the wrapped FIFO during a bounded drain");
    wio_t *io = openSocket(false);
    for (char c = 'A'; c <= 'C'; ++c)
        twfRequire(wioWrite(io, makeBuffer(1, 1, c)) == 0, "connecting byte escaped the FIFO");
    const size_t charge = wioGetWriteCharge(io);
    wioSetCallBackWrite(io, appendDuringDrain);
    discard wloopProcessEvents(env.loop, 0);
    requireUsage(io, 3, charge, 3);
    char wire[6];
    twfRequire(recv(peer, wire, sizeof(wire), MSG_DONTWAIT) == 3 && memoryEqual(wire, "ABC", 3),
               "callback changed the captured write order or extended the turn");
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(recv(peer, wire, sizeof(wire), MSG_DONTWAIT) == 3 && memoryEqual(wire, "DEF", 3),
               "wrapped growth lost or reordered callback writes");
    cleanup(io);
}

static void testBoundedConnectDrain(bool overflow)
{
    twfSetCase("a long connecting queue yields without losing its wake");
    wio_t *io = openSocket(false);
    for (size_t i = 0; i < 65; ++i)
        twfRequire(wioWrite(io, makeBuffer(1, 1, (char) i)) == 0, "connecting byte escaped the FIFO");
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(connects == 1 && wioGetWriteBufSize(io) == 1 && (io->events & WW_WRITE),
               "connect did not yield with a writable suffix");
    if (overflow)
    {
        twfRequire(wioTryWriteTcp(io, makeBuffer(MAX_WRITE_BUFSIZE, 0, 0)) == kWioWriteOverflow &&
                       wioCheckWriteComplete(io),
                   "overflow mistook a yielded suffix for a started write");
        wioClose(io);
        io = NULL;
    }
    discard      wloopProcessEvents(env.loop, 0);
    char         wire[65];
    const size_t expected = overflow ? 64 : 65;
    twfRequire(recv(peer, wire, sizeof(wire), MSG_DONTWAIT) == (ssize_t) expected,
               "yield lost ownership of the suffix");
    for (size_t i = 0; i < expected; ++i)
        twfRequire(wire[i] == (char) i, "yield reordered queued bytes");
    cleanup(io);
}

int main(void)
{
    twfWorkerEnvSetup(&env, 128U * 1024U, 0);
    twfRequire(wloopPrepareWakeup(env.loop), "could not prepare the wake descriptor before socket reuse");
    for (unsigned i = 0; i < 2; ++i)
    {
        testConnectOutput(i != 0, false);
        testConnectOutput(i != 0, true);
    }
    testThresholds();
    testLimitAndEmpty();
    testActiveWriteLimit(false);
    testActiveWriteLimit(true);
    testWrappedGrowth();
    testBoundedConnectDrain(false);
    testBoundedConnectDrain(true);
    twfWorkerEnvTeardown(&env);
    puts("tcp_write_queue_test: all cases passed");
    return 0;
}
