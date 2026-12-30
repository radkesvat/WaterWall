#include "wevent.h"
#include "global_state.h"
#include "loggers/internal_logger.h"
#include "tcp_socket_diag.h"
#include "watomic.h"
#include "werr.h"
#include "wloop_internal.h"
#include "wsocket.h"

uint64_t wloopGetNextEventID(void)
{
    static atomic_ullong last_id;
    return atomicIncU64Relaxed(&last_id) + UINT64_C(1);
}

uint32_t wioSetNextID(void)
{
    static atomic_u32_t last_id;
    return atomicIncU32Relaxed(&last_id) + UINT32_C(1);
}

static wio_type_e descriptorType(int fd)
{
    int       type   = 0;
    socklen_t optlen = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, (char *) &type, &optlen) == 0)
    {
        switch (type)
        {
        case SOCK_STREAM:
            return WIO_TYPE_TCP;
        case SOCK_DGRAM:
            return WIO_TYPE_UDP;
        case SOCK_RAW:
            return WIO_TYPE_IP;
        default:
            return WIO_TYPE_SOCKET;
        }
    }
    if (socketERRNO() != ENOTSOCK)
        return WIO_TYPE_TCP;

    switch (fd)
    {
    case 0:
        return WIO_TYPE_STDIN;
    case 1:
        return WIO_TYPE_STDOUT;
    case 2:
        return WIO_TYPE_STDERR;
    default:
        return WIO_TYPE_FILE;
    }
}

void wioCloseUnregistered(int fd)
{
#ifdef OS_WIN
    if (descriptorType(fd) & WIO_TYPE_SOCKET)
        closesocket(fd);
    else
        _close(fd);
#else
    close(fd);
#endif
}

wio_t *wioCreate(wloop_t *loop, int fd, bool borrowed, wio_type_e known_type)
{
    const wio_type_e type      = known_type == WIO_TYPE_UNKNOWN ? descriptorType(fd) : known_type;
    const bool       is_socket = (type & WIO_TYPE_SOCKET) != 0;
    // Do all fallible setup before taking ownership of a fresh descriptor.
    if (is_socket && nonBlocking(fd) != 0)
    {
        const int error = socketERRNO();
        wloge("failed to set fd[%d] nonblocking: %s:%d, rejecting socket", fd, socketStrError(error), error);
#ifdef OS_WIN
        WSASetLastError(error);
#else
        errno = error;
#endif
        return NULL;
    }

    wio_t *io = threadsafegenericpoolGetItem(getWorkerWiosPool(loop->wid));
    memoryZero(io, sizeof(*io));
    io->refc             = 1;
    io->loop             = loop;
    io->event_type       = WEVENT_TYPE_IO;
    io->priority         = WEVENT_NORMAL_PRIORITY;
    io->id               = wioSetNextID();
    io->fd               = fd;
    io->borrowed         = borrowed;
    io->io_type          = type;
    io->last_read_hrtime = io->last_write_hrtime = loop->cur_hrtime;
    io->tcp_read_min_payload                     = 1;
    bufferbudgetInit(&io->write_budget, (buffer_budget_cost_t) {MAX_WRITE_BUFSIZE, MAX_WRITE_BUFSIZE});
#ifdef EVENT_POLL
    io->event_index[0] = io->event_index[1] = -1;
#endif
#ifdef OS_WIN
    io->fd_is_socket = is_socket;
#endif
    if (is_socket)
    {
        EVENTLOOP_ALLOC(io->localaddr, sizeof(sockaddr_u));
        EVENTLOOP_ALLOC(io->peeraddr, sizeof(sockaddr_u));
        socklen_t addrlen = sizeof(sockaddr_u);
        discard   getsockname(fd, io->localaddr, &addrlen);
        if (type & WIO_TYPE_SOCK_STREAM)
        {
            addrlen = sizeof(sockaddr_u);
            discard getpeername(fd, io->peeraddr, &addrlen);
        }
    }
    return io;
}

_Noreturn void wioAbortDetached(const wio_t *io)
{
    LOGF("Illegal access to detached WIO fd=%d", io->fd);
    abortProgramNow(1);
}

void wioRef(wio_t *io)
{
    if (UNLIKELY(io->refc == 0 || io->refc == UINT32_MAX))
    {
        LOGF("wioRef: invalid reference count %u", io->refc);
        abortProgramNow(1);
    }
    ++io->refc;
}

void wioUnref(wio_t *io)
{
    if (UNLIKELY(io->refc == 0))
    {
        LOGF("wioUnref: reference count underflow");
        abortProgramNow(1);
    }
    if (--io->refc != 0)
        return;

    // The fd may already belong to a replacement. Never touch the table here.
    assert(io->closed && io->fd < 0 && ! io->pending && ! io->active);
#ifdef EVENT_IOCP
    assert(io->iocp_live_records == 0 && io->iocp_posted_head == NULL && io->iocp_posted_tail == NULL &&
           io->iocp_completed_head == NULL && io->iocp_completed_tail == NULL && io->iocp_held_recv == NULL &&
           io->iocp_send_active == NULL && io->iocp_accept_records == 0 && io->iocp_accept_retry_timer == NULL);
#endif
    assert(io->connect_timer == NULL && io->close_timer == NULL && io->read_timer == NULL && io->write_timer == NULL &&
           io->keepalive_timer == NULL && io->heartbeat_timer == NULL);
    bufferbudgetAssertEmpty(&io->write_budget);
    EVENTLOOP_FREE(io->localaddr);
    EVENTLOOP_FREE(io->peeraddr);
    threadsafegenericpoolReuseItem(getWorkerWiosPool(io->loop->wid), io);
}

static bool wioHasOutput(const wio_t *io)
{
#ifdef EVENT_IOCP
    // A completing send still serializes writes from its callback.
    if (io->iocp_send_active != NULL)
        return true;
#endif
    return ! write_queue_is_empty(&io->write_queue);
}

static void wioDiscardWrites(wio_t *io, isize_t keep)
{
    while (write_queue_size(&io->write_queue) > keep)
    {
        const wio_write_t item = write_queue_pull_back(&io->write_queue);
        bufferbudgetRelease(&io->write_budget, (buffer_budget_cost_t) {sbufGetLength(item.buf), item.charge});
        bufferpoolReuseBuffer(io->loop->bufpool, item.buf);
    }
}

static bool wioAdmitWrite(wio_t *io, sbuf_t *buf)
{
    wioRequireAttached(io);
    if (! io->closed && io->loop->normal_admission_open)
        return true;
    // A reentrant write during close must preserve the terminal error.
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    return false;
}

static int wioSendDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local_addr)
{
    assert(write_queue_is_empty(&io->write_queue));
    wloop_t *loop = io->loop;
    wloopEnterOperation();
    int result = wioBackendWriteDatagram(io, buf, peer_addr, local_addr);
    wloopLeaveOperation(loop);
    return result;
}

int wioWriteDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr)
{
    return wioWriteDatagramFrom(io, buf, peer_addr, NULL);
}

int wioWriteDatagramFrom(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local_addr)
{
    const int result = wioWriteDatagramChecked(io, buf, peer_addr, local_addr);
    return result == kWioWriteDropped ? 0 : result;
}

int wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local_addr)
{
    assert(local_addr == NULL || io->io_type == WIO_TYPE_UDP);
    if (! wioAdmitWrite(io, buf))
        return -1;
    if ((io->io_type & (WIO_TYPE_SOCK_DGRAM | WIO_TYPE_SOCK_RAW)) == 0)
    {
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        io->error = EINVAL;
        return -1;
    }
    return wioSendDatagram(io, buf, peer_addr, local_addr);
}

static int wioWriteOverflow(wio_t *io, sbuf_t *buf, bool adapter_write)
{
    const buffer_budget_cost_t used   = bufferbudgetGetUsage(&io->write_budget);
    const buffer_budget_cost_t limits = bufferbudgetGetLimits(&io->write_budget);
    wloge("closing socket: write queue limit exceeded (fd=%d, queued_bytes=%zu, incoming_bytes=%zu, "
          "limit_bytes=%zu, queued_charge=%zu, charge_limit=%zu)",
          wioGetFD(io),
          used.bytes,
          sbufGetLength(buf),
          limits.bytes,
          used.charge,
          limits.charge);
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    if (adapter_write)
    {
        // Only a started write can outlive adapter overflow. The native
        // IOCP operation is already outside the software queue.
#ifdef EVENT_IOCP
        wioDiscardWrites(io, 0);
#else
        wioDiscardWrites(io, io->write_started);
#endif
        return kWioWriteOverflow;
    }
    io->error = WERR_OVER_LIMIT;
    return wioFailWrite(io, -1);
}

// Both backends publish an exact remainder before any progress callback.
// Direct writes need no FIFO allocation. A synchronous completion can retire io.
static int wioWriteStream(wio_t *io, sbuf_t *buf, bool more_after, bool adapter_write)
{
    const buffer_budget_cost_t cost = bufferbudgetGetCost(buf);
    if (UNLIKELY(! bufferbudgetTryAcquire(&io->write_budget, cost)))
        return wioWriteOverflow(io, buf, adapter_write);

    if (cost.bytes == 0)
    {
        bufferbudgetRelease(&io->write_budget, cost);
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        return 0;
    }

    const bool direct  = ! io->connecting && ! wioHasOutput(io);
    const int  written = direct ? wioBackendTryWrite(io, buf, more_after) : 0;
    if (UNLIKELY(written < 0))
    {
        bufferbudgetRelease(&io->write_budget, cost);
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        wioIocpAfterDirectSend(io);
        return (io->io_type & WIO_TYPE_SOCK_STREAM) ? wioFailWrite(io, written) : written;
    }

    if ((size_t) written == cost.bytes)
    {
        bufferbudgetRelease(&io->write_budget, cost);
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
    }
    else
    {
        bufferbudgetReleaseBytes(&io->write_budget, (size_t) written);
        wio_write_t *slot = write_queue_push_back(&io->write_queue, (wio_write_t) {.buf = buf, .charge = cost.charge});
        assert(slot != NULL);
        discard slot;
        if (! direct)
            return 0;
        const int error = wioBackendStartWrites(io, false);
        if (UNLIKELY(error != 0))
        {
            io->error = error < 0 ? -error : error;
            wioIocpAfterDirectSend(io);
            return wioFailWrite(io, error);
        }
    }

    wioIocpAfterDirectSend(io);
    if (written > 0)
    {
        io->last_write_hrtime = io->loop->cur_hrtime;
        wloopInvokeWriteCallback(io);
    }
    return written;
}

static int wioWriteImpl(wio_t *io, sbuf_t *buf, bool more_after, bool adapter_write)
{
    if (sbufIsSplice(buf))
    {
#if WW_HAVE_SPLICE
        if (UNLIKELY(io->io_type != WIO_TYPE_TCP && io->io_type != WIO_TYPE_UDP))
        {
            LOGF("wioWrite: splice buffers require a TCP or UDP destination");
            abortProgramNow(1);
        }
#else
        LOGF("wioWrite: splice is unsupported on this build");
        abortProgramNow(1);
#endif
    }
    if (! wioAdmitWrite(io, buf))
        return -1;
    if ((io->io_type & (WIO_TYPE_SOCK_DGRAM | WIO_TYPE_SOCK_RAW)) != 0)
    {
        // Snapshot the default peer before any callback can change it.
        sockaddr_u peer = *io->peeraddr_u;
        const int  result = wioSendDatagram(io, buf, &peer, NULL);
        return result == kWioWriteDropped ? 0 : result;
    }
    // Successful completion callbacks may run inline. Save the loop independently
    // because the callback can close, free or transfer the original socket.
    wloop_t *loop = io->loop;
    wloopEnterOperation();
    int result = wioWriteStream(io, buf, more_after, adapter_write);
    wloopLeaveOperation(loop);
    return result;
}

int wioWrite(wio_t *io, sbuf_t *buf)
{
    return wioWriteImpl(io, buf, false, false);
}

int wioWriteWithHint(wio_t *io, sbuf_t *buf, bool more_after)
{
    return wioWriteImpl(io, buf, more_after, false);
}

int wioTryWriteTcp(wio_t *io, sbuf_t *buf)
{
    assert(io->io_type == WIO_TYPE_TCP);
    return wioWriteImpl(io, buf, false, true);
}

int wioFailWrite(wio_t *io, int result)
{
    // Exact-loop authority during a nested callback does not transfer WIO
    // ownership. A foreign worker can only submit a generation-checked request.
    if ((io->loop->worker_owned || currentThreadIsWorker()) && ! currentThreadOwnsWorker((wid_t) io->loop->wid))
    {
        if (wioCloseAsync(io) != 0)
            return -1;
    }
    else
    {
        assert(io->error != 0); // A fatal write cannot enter graceful output drain.
        wioClose(io);
        return kWioWriteTerminal;
    }
    // A backend error cannot impersonate an owner notification or budget refusal.
    return result < 0 && result != kWioWriteTerminal && result != kWioWriteOverflow ? result : -1;
}

static void wioCancelTimers(wio_t *io)
{
    wioDelConnectTimer(io);
    wioDelCloseTimer(io);
    wioDelReadTimer(io);
    wioDelWriteTimer(io);
    wioDelKeepaliveTimer(io);
    wioDelHeartBeatTimer(io);
}

// Only classify a result reported by the dial itself. A reset, cancellation
// or unknown result cannot prove why the connection ended. IOCP completions
// carry Win32 errors while immediate failures carry Winsock errors.
void wioFailConnect(wio_t *io, int error)
{
    if (io->io_type == WIO_TYPE_TCP && ! io->connected)
    {
        switch (error)
        {
#ifdef OS_WIN
        case ERROR_CONNECTION_REFUSED:
        case ERROR_HOST_UNREACHABLE:
        case ERROR_NETWORK_UNREACHABLE:
        case WSAECONNREFUSED:
        case WSAEHOSTUNREACH:
        case WSAENETUNREACH:
        case WSAEADDRNOTAVAIL:
        case WSAEACCES:
#else
        case ECONNREFUSED:
        case EHOSTUNREACH:
        case ENETUNREACH:
        case EADDRNOTAVAIL:
        case EACCES:
        case EPERM:
#endif
            io->connect_failure = kWioConnectFailed;
            break;
#ifdef OS_WIN
        case WSAETIMEDOUT:
        case ERROR_SEM_TIMEOUT:
        case ERROR_TIMEOUT:
#endif
        case ETIMEDOUT:
            io->connect_failure = kWioConnectTimedOut;
            break;
        }
    }
    wioCloseWithError(io, error);
}

void wioConnectTimeout(wtimer_t *timer)
{
    wio_t *io                          = timer->privdata;
    io->connect_timer                  = NULL;
    char localaddrstr[SOCKADDR_STRLEN] = {0};
    char peeraddrstr[SOCKADDR_STRLEN]  = {0};
    wlogw("closing connection: connect timeout (fd=%d, timeout_ms=%d) [%s] <=> [%s]",
          wioGetFD(io),
          io->connect_timeout ? io->connect_timeout : WIO_DEFAULT_CONNECT_TIMEOUT,
          SOCKADDR_STR(io->localaddr, localaddrstr),
          SOCKADDR_STR(io->peeraddr, peeraddrstr));
    wioFailConnect(io, ETIMEDOUT);
}

static void wioCloseTimeout(wtimer_t *timer)
{
    wio_t *io                          = timer->privdata;
    io->close_timer                    = NULL;
    char localaddrstr[SOCKADDR_STRLEN] = {0};
    char peeraddrstr[SOCKADDR_STRLEN]  = {0};
    wlogw("forcing socket close: output drain timeout (fd=%d, queued_bytes=%zu, timeout_ms=%d) [%s] <=> [%s]",
          wioGetFD(io),
          wioGetWriteBufSize(io),
          io->close_timeout ? io->close_timeout : WIO_DEFAULT_CLOSE_TIMEOUT,
          SOCKADDR_STR(io->localaddr, localaddrstr),
          SOCKADDR_STR(io->peeraddr, peeraddrstr));
    wioCloseWithError(io, ETIMEDOUT);
}

static void wioReleaseFD(wio_t *io)
{
    const int fd = io->fd;
    io->fd       = -1;
    assert(fd >= 0);
    if (io->borrowed)
    {
        return;
    }
#ifdef OS_WIN
    if (io->fd_is_socket)
    {
        closesocket(fd);
    }
    else
    {
        _close(fd);
    }
#else
    close(fd);
#endif
}

static void wioNotifyClose(void *context)
{
    wio_t    *io       = context;
    wclose_cb close_cb = io->close_cb;
    io->close_cb       = NULL;
    close_cb(io);
}

int wioClose(wio_t *io)
{
    if (io->closed)
        return 0; // A close callback can close its own socket again.

    // Keep the base reference and descriptor through cancellation and notification.
    io->closed     = 1;
    io->connected  = 0;
    io->connecting = 0;
    // A canceled handoff has no watcher and may be closed off-worker.
    if (io->active)
        wioDel(io, WW_RDWR);
    wioCancelTimers(io);
    wioDiscardWrites(io, 0);
    write_queue_drop(&io->write_queue);
    io->write_queue = write_queue_init();

    wloop_t   *loop   = io->loop;
    const bool notify = io->close_cb != NULL;
    if (notify)
    {
        wloopEnterOperation();
        wloopInvokeControlCallback(loop, wioNotifyClose, io);
    }
    if (! io->detached)
    {
        // The callback may have grown the table.
        assert(io->fd >= 0 && (size_t) io->fd < loop->ios.maxsize && loop->ios.ptr[io->fd] == io);
        loop->ios.ptr[io->fd] = NULL;
    }
    wioReleaseFD(io);
    wioUnref(io);
    if (notify)
        wloopLeaveOperation(loop);
    return 0;
}

void wioReleaseNoClose(wio_t *io)
{
    if (io == NULL)
        return;
    wioRequireAttached(io);
    if (io->closed || wioIsDraining(io))
        return;
    assert(currentThreadOwnsWorker((wid_t) io->loop->wid));
    io->borrowed = 1;
    io->close_cb = NULL;
    wioClose(io);
}

static bool wioCanDrain(const wio_t *io)
{
    return io->io_type == WIO_TYPE_TCP && ! io->connecting && io->error == 0 &&
           (! io->peer_write_shutdown || io->preserve_output_on_eof) && wioHasOutput(io);
}

bool wioTryStartCloseDrain(wio_t *io)
{
    wioRequireAttached(io);
    if (io->closed || ! wioCanDrain(io) || ! io->loop->normal_admission_open)
        return false;
    if (wioIsDraining(io))
        return true;
    const int timeout = io->close_timeout ? io->close_timeout : WIO_DEFAULT_CLOSE_TIMEOUT;
    io->close_timer   = wtimerAdd(io->loop, wioCloseTimeout, (uint32_t) timeout, 1);
    if (io->close_timer == NULL)
        return false;
    io->close_timer->privdata = io;
    wioDelHeartBeatTimer(io);
    return true;
}

void wioCloseAfterDrain(wio_t *io)
{
    wioRequireAttached(io);
    if (io->closed)
        return;
    if (! wioCanDrain(io))
    {
        wioClose(io);
        return;
    }

    if (wioTryStartCloseDrain(io))
        return;
#ifdef EVENT_IOCP
    wioCloseWithError(io, WSA_OPERATION_ABORTED);
#else
    wioCloseWithError(io, ECANCELED);
#endif
}

int wioCloseWithError(wio_t *io, int error)
{
    wioRequireAttached(io);
    assert(error != 0);
    if (! io->closed)
        io->error = error;
    return wioClose(io);
}

void wioSetContext(wio_t *io, void *ctx)
{
    weventSetUserData(io, ctx);
}

void *wioGetContext(wio_t *io)
{
    return weventGetUserdata(io);
}

bool wioIsOpened(wio_t *io)
{
    assert(io == NULL || ! io->detached);
    return io != NULL && ! io->closed;
}

bool wioIsConnected(wio_t *io)
{
    return wioIsOpened(io) && io->connected;
}

bool wioIsClosed(wio_t *io)
{
    return ! wioIsOpened(io);
}

bool wioHasReadEOF(const wio_t *io)
{
    assert(! io->detached);
    return io->read_eof;
}

bool wioHasPeerWriteShutdown(const wio_t *io)
{
    assert(! io->detached);
    return io->peer_write_shutdown;
}

void wioSetPeerWriteShutdownDetection(wio_t *io, bool enabled)
{
    wioRequireAttached(io);
    assert(wioIsOpened(io) && ! io->read_eof);
    io->detect_peer_write_shutdown = enabled;
}

void wioPauseTcpRead(wio_t *io)
{
    wioRequireAttached(io);
    if (io->closed)
        return;
    assert(io->io_type == WIO_TYPE_TCP);
    io->read_flags &= ~(uint32_t) WIO_READ_WATCH_EOF;
#ifdef EVENT_IOCP
    /* Withdrawing interest would cancel a WSARecv that may already own bytes. */
    io->iocp_read_paused = 1;
#else
    discard wioReadStop(io);
#endif
}

int wioPauseTcpReadWatchingEOF(wio_t *io)
{
    assert(io->io_type == WIO_TYPE_TCP);
    // Pause can arrive during Init, before the first read was armed.
    int result = wioRead(io);
    if (result != 0)
        return result;
    io->read_flags |= WIO_READ_WATCH_EOF;
#ifdef EVENT_IOCP
    // Retain a completed data receive until Resume. An empty receive can finish now.
    io->iocp_read_paused = 1;
#endif
    return 0;
}

void wioHandleReadEOF(wio_t *io)
{
    if (io->read_eof)
        return;
    io->read_eof = 1;
    if (io->detect_peer_write_shutdown && io->error == 0)
        io->peer_write_shutdown = tcpSocketPeerHasWriteShutdown(wioGetFD(io));

    if (io->io_type & WIO_TYPE_SOCK_STREAM)
    {
        // EOF stays readable. Do not disturb write interest in this same batch.
        io->read_flags &= ~(uint32_t) WIO_READ_WATCH_EOF;
        wioReadStop(io);
        if (io->read_eof_cb != NULL && io->error == 0)
        {
            wio_cb notify   = io->read_eof_cb;
            io->read_eof_cb = NULL;
            notify(io);
            return;
        }
        wioCloseAfterDrain(io);
    }
}

uint32_t wioGetID(wio_t *io)
{
    assert(! io->detached);
    return io->id;
}

int wioGetFD(const wio_t *io)
{
    return io->fd;
}

int wioEnableSplice(wio_t *io)
{
    wioRequireAttached(io);
    assert(! io->closed);
#if WW_HAVE_SPLICE
    io->splice_enabled = 1;
    return 0;
#else
    discard io;
    errno = ENOSYS;
    return -1;
#endif
}

void wioDisableSplice(wio_t *io)
{
    wioRequireAttached(io);
    io->splice_enabled = 0;
}

bool wioIsSpliceEnabled(const wio_t *io)
{
    assert(! io->detached);
    return io->splice_enabled;
}

wio_type_e wioGetType(wio_t *io)
{
    assert(! io->detached);
    return io->io_type;
}

int wioGetError(wio_t *io)
{
    assert(! io->detached);
    return io->error;
}

wio_connect_failure_t wioGetConnectFailure(const wio_t *io)
{
    assert(! io->detached);
    return io->connect_failure;
}

int wioGetEvents(wio_t *io)
{
    assert(! io->detached);
    return io->events;
}

int wioGetREvents(wio_t *io)
{
    assert(! io->detached);
    return io->revents;
}

sockaddr_u *wioGetLocaladdrU(wio_t *io)
{
    wioRequireAttached(io);
    return io->localaddr_u;
}

bool wioGetDatagramLocalAddresses(wio_t *io, sockaddr_u *destination, sockaddr_u *reply_source)
{
    wioRequireAttached(io);
    assert(io->io_type == WIO_TYPE_UDP);
    if (io->udp_track_local_address && io->udp_local_address.sa.sa_family == AF_UNSPEC)
        return false;
    *destination  = io->udp_track_local_address ? io->udp_local_address : *io->localaddr_u;
    *reply_source = io->udp_track_local_address ? io->udp_reply_address : (sockaddr_u) {0};
    return true;
}

sockaddr_u *wioGetPeerAddrU(wio_t *io)
{
    wioRequireAttached(io);
    return io->peeraddr_u;
}

struct sockaddr *wioGetLocaladdr(wio_t *io)
{
    wioRequireAttached(io);
    return io->localaddr;
}

struct sockaddr *wioGetPeerAddr(wio_t *io)
{
    wioRequireAttached(io);
    return io->peeraddr;
}

waccept_cb wioGetCallBackAccept(wio_t *io)
{
    wioRequireAttached(io);
    return io->accept_cb;
}

wconnect_cb wioGetCallBackConnect(wio_t *io)
{
    wioRequireAttached(io);
    return io->connect_cb;
}

wread_cb wioGetCallBackRead(wio_t *io)
{
    wioRequireAttached(io);
    return io->read_cb;
}

wwrite_cb wioGetCallBackWrite(wio_t *io)
{
    wioRequireAttached(io);
    return io->write_cb;
}

wclose_cb wioGetCallBackClose(wio_t *io)
{
    wioRequireAttached(io);
    return io->close_cb;
}

void wioSetCallBackAccept(wio_t *io, waccept_cb accept_cb)
{
    wioRequireAttached(io);
    if (! io->closed || accept_cb == NULL)
        io->accept_cb = accept_cb;
}

void wioSetCallBackConnect(wio_t *io, wconnect_cb connect_cb)
{
    wioRequireAttached(io);
    if (! io->closed || connect_cb == NULL)
        io->connect_cb = connect_cb;
}

void wioSetCallBackRead(wio_t *io, wread_cb read_cb)
{
    wioRequireAttached(io);
    if (! io->closed || read_cb == NULL)
        io->read_cb = read_cb;
}

void wioSetCallBackReadEOF(wio_t *io, wio_cb read_eof_cb)
{
    wioRequireAttached(io);
    if (read_eof_cb != NULL)
    {
        if (io->closed || io->read_eof)
            return;
        assert(io->io_type & WIO_TYPE_SOCK_STREAM);
        io->preserve_output_on_eof = 1;
    }
    io->read_eof_cb = read_eof_cb;
}

void wioSetCallBackWrite(wio_t *io, wwrite_cb write_cb)
{
    wioRequireAttached(io);
    if (! io->closed || write_cb == NULL)
        io->write_cb = write_cb;
}

void wioSetCallBackClose(wio_t *io, wclose_cb close_cb)
{
    wioRequireAttached(io);
    if (! io->closed)
        io->close_cb = close_cb;
}

static void wioNotifyAccept(void *context)
{
    wio_t *io = context;
    io->accept_cb(io);
}

void wioAcceptCallBack(wio_t *io)
{
    if (! io->closed && io->accept_cb != NULL)
        wloopInvokeNormalCallback(io->loop, wioNotifyAccept, io);
}

static void wioNotifyConnected(void *context)
{
    wio_t *io = context;
    if (! write_queue_is_empty(&io->write_queue))
    {
        // An immediately successful NIO connect runs from a copied event.
        // Its WIO may have no pending-list reference while writes call out.
        wioRef(io);
        const int error = wioBackendStartWrites(io, true);
        if (UNLIKELY(error != 0))
            wioCloseWithError(io, error < 0 ? -error : error);
        const bool closed = io->closed;
        wioUnref(io);
        if (closed)
            return;
    }
    if (io->connect_cb != NULL)
        io->connect_cb(io);
}

void wioConnectCallBack(wio_t *io)
{
    if (io->closed)
        return;
    wioDelConnectTimer(io);
    io->connecting = 0;
    io->connected  = 1;
    // Keep write feedback behind the complete connect callback including Est.
    wloopInvokeNormalCallback(io->loop, wioNotifyConnected, io);
}

void wioHandleRead(wio_t *io, sbuf_t *buf)
{
    // Both backends enter this path only under the whole readiness/completion batch.
    assert(wloopCurrentThreadInNormalCallback(io->loop));
    if (io->read_flags & WIO_READ_ONCE)
    {
        io->read_flags &= ~(uint32_t) WIO_READ_ONCE;
        wioReadStop(io);
    }
    if (io->read_cb != NULL)
        io->read_cb(io, buf);
    else
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
}

void wioSetType(wio_t *io, wio_type_e type)
{
    wioRequireAttached(io);
    io->io_type = type;
}

void wioSetLocaladdr(wio_t *io, struct sockaddr *addr, int addrlen)
{
    wioRequireAttached(io);
    if (io->localaddr == NULL)
    {
        EVENTLOOP_ALLOC(io->localaddr, sizeof(sockaddr_u));
    }
    memoryCopy(io->localaddr, addr, (size_t) addrlen);
}

void wioSetPeerAddr(wio_t *io, struct sockaddr *addr, int addrlen)
{
    wioRequireAttached(io);
    if (io->peeraddr == NULL)
    {
        EVENTLOOP_ALLOC(io->peeraddr, sizeof(sockaddr_u));
    }
    memoryCopy(io->peeraddr, addr, (size_t) addrlen);
}

void wioDelConnectTimer(wio_t *io)
{
    if (io->connect_timer)
    {
        wtimerDelete(io->connect_timer);
        io->connect_timer   = NULL;
        io->connect_timeout = 0;
    }
}

void wioDelCloseTimer(wio_t *io)
{
    if (io->close_timer)
    {
        wtimerDelete(io->close_timer);
        io->close_timer   = NULL;
        io->close_timeout = 0;
    }
}

void wioDelReadTimer(wio_t *io)
{
    if (io->read_timer)
    {
        wtimerDelete(io->read_timer);
        io->read_timer   = NULL;
        io->read_timeout = 0;
    }
}

void wioDelWriteTimer(wio_t *io)
{
    if (io->write_timer)
    {
        wtimerDelete(io->write_timer);
        io->write_timer   = NULL;
        io->write_timeout = 0;
    }
}

void wioDelKeepaliveTimer(wio_t *io)
{
    if (io->keepalive_timer)
    {
        wtimerDelete(io->keepalive_timer);
        io->keepalive_timer   = NULL;
        io->keepalive_timeout = 0;
    }
}

void wioDelHeartBeatTimer(wio_t *io)
{
    if (io->heartbeat_timer)
    {
        wtimerDelete(io->heartbeat_timer);
        io->heartbeat_timer    = NULL;
        io->heartbeat_interval = 0;
        io->heartbeat_fn       = NULL;
    }
}

void wioSetConnectTimeout(wio_t *io, int timeout_ms)
{
    wioRequireAttached(io);
    io->connect_timeout = timeout_ms;
}

void wioSetCloseTimeout(wio_t *io, int timeout_ms)
{
    wioRequireAttached(io);
    io->close_timeout = timeout_ms;
}

static void __read_timeout_cb(wtimer_t *timer)
{
    wio_t   *io          = (wio_t *) timer->privdata;
    uint64_t inactive_ms = (io->loop->cur_hrtime - io->last_read_hrtime) / 1000;
    if (inactive_ms + 100 < (uint64_t) io->read_timeout)
    {
        if (! wtimerReset(io->read_timer, (uint32_t) ((uint64_t) io->read_timeout - inactive_ms)))
        {
            io->read_timer = NULL;
        }
    }
    else
    {
        if (io->io_type & WIO_TYPE_SOCKET)
        {
            char localaddrstr[SOCKADDR_STRLEN] = {0};
            char peeraddrstr[SOCKADDR_STRLEN]  = {0};
            wlogw("closing socket: read timeout (fd=%d, inactive_ms=%llu, timeout_ms=%d) [%s] <=> [%s]",
                  wioGetFD(io),
                  (unsigned long long) inactive_ms,
                  io->read_timeout,
                  SOCKADDR_STR(io->localaddr, localaddrstr),
                  SOCKADDR_STR(io->peeraddr, peeraddrstr));
        }
        io->read_timer = NULL;
        wioCloseWithError(io, ETIMEDOUT);
    }
}

void wioSetReadTimeout(wio_t *io, int timeout_ms)
{
    wioRequireAttached(io);
    if (io->closed)
        return;
    if (timeout_ms <= 0)
    {
        // del
        wioDelReadTimer(io);
        return;
    }

    if (io->read_timer)
    {
        // reset
        wtimerReset(io->read_timer, (uint32_t) timeout_ms);
    }
    else
    {
        // add
        io->read_timer           = wtimerAdd(io->loop, __read_timeout_cb, (uint32_t) timeout_ms, 1);
        if (io->read_timer != NULL)
        {
            io->read_timer->privdata = io;
        }
    }
    io->read_timeout = timeout_ms;
}

static void __write_timeout_cb(wtimer_t *timer)
{
    wio_t   *io          = (wio_t *) timer->privdata;
    uint64_t inactive_ms = (io->loop->cur_hrtime - io->last_write_hrtime) / 1000;
    if (inactive_ms + 100 < (uint64_t) io->write_timeout)
    {
        if (! wtimerReset(io->write_timer, (uint32_t) ((uint64_t) io->write_timeout - inactive_ms)))
        {
            io->write_timer = NULL;
        }
    }
    else
    {
        if (io->io_type & WIO_TYPE_SOCKET)
        {
            char localaddrstr[SOCKADDR_STRLEN] = {0};
            char peeraddrstr[SOCKADDR_STRLEN]  = {0};
            wlogw("closing socket: write timeout (fd=%d, inactive_ms=%llu, timeout_ms=%d, queued_bytes=%zu) "
                  "[%s] <=> [%s]",
                  wioGetFD(io),
                  (unsigned long long) inactive_ms,
                  io->write_timeout,
                  wioGetWriteBufSize(io),
                  SOCKADDR_STR(io->localaddr, localaddrstr),
                  SOCKADDR_STR(io->peeraddr, peeraddrstr));
        }
        io->write_timer = NULL;
        wioCloseWithError(io, ETIMEDOUT);
    }
}

void wiosSetWriteTimeout(wio_t *io, int timeout_ms)
{
    wioRequireAttached(io);
    if (io->closed)
        return;
    if (timeout_ms <= 0)
    {
        // del
        wioDelWriteTimer(io);
        return;
    }

    if (io->write_timer)
    {
        // reset
        wtimerReset(io->write_timer, (uint32_t) timeout_ms);
    }
    else
    {
        // add
        io->write_timer           = wtimerAdd(io->loop, __write_timeout_cb, (uint32_t) timeout_ms, 1);
        if (io->write_timer != NULL)
        {
            io->write_timer->privdata = io;
        }
    }
    io->write_timeout = timeout_ms;
}

static void __keepalive_timeout_cb(wtimer_t *timer)
{
    wio_t   *io             = (wio_t *) timer->privdata;
    uint64_t last_rw_hrtime = max(io->last_read_hrtime, io->last_write_hrtime);
    uint64_t inactive_ms    = (io->loop->cur_hrtime - last_rw_hrtime) / 1000;
    if (inactive_ms + 100 < (uint64_t) io->keepalive_timeout)
    {
        if (! wtimerReset(io->keepalive_timer, (uint32_t) ((uint64_t) io->keepalive_timeout - inactive_ms)))
        {
            io->keepalive_timer = NULL;
        }
    }
    else
    {
        if (io->io_type & WIO_TYPE_SOCKET)
        {
            char localaddrstr[SOCKADDR_STRLEN] = {0};
            char peeraddrstr[SOCKADDR_STRLEN]  = {0};
            wlogd("closing socket: keepalive timeout (fd=%d, inactive_ms=%llu, timeout_ms=%d) [%s] <=> [%s]",
                  wioGetFD(io),
                  (unsigned long long) inactive_ms,
                  io->keepalive_timeout,
                  SOCKADDR_STR(io->localaddr, localaddrstr),
                  SOCKADDR_STR(io->peeraddr, peeraddrstr));
        }
        io->keepalive_timer = NULL;
        wioCloseWithError(io, ETIMEDOUT);
    }
}

void wioSetKeepaliveTimeout(wio_t *io, int timeout_ms)
{
    wioRequireAttached(io);
    if (io->closed)
        return;
    if (timeout_ms <= 0)
    {
        // del
        wioDelKeepaliveTimer(io);
        return;
    }

    if (io->keepalive_timer)
    {
        // reset
        wtimerReset(io->keepalive_timer, (uint32_t) timeout_ms);
    }
    else
    {
        // add
        io->keepalive_timer           = wtimerAdd(io->loop, __keepalive_timeout_cb, (uint32_t) timeout_ms, 1);
        if (io->keepalive_timer != NULL)
        {
            io->keepalive_timer->privdata = io;
        }
    }
    io->keepalive_timeout = timeout_ms;
}

static void __heartbeat_timer_cb(wtimer_t *timer)
{
    wio_t *io = (wio_t *) timer->privdata;
    if (io && io->heartbeat_fn)
    {
        io->heartbeat_fn(io);
    }
}

void wioSetHeartBeat(wio_t *io, int interval_ms, wio_send_heartbeat_fn fn)
{
    wioRequireAttached(io);
    if (io->closed || wioIsDraining(io))
        return;
    if (interval_ms <= 0)
    {
        // del
        wioDelHeartBeatTimer(io);
        return;
    }

    if (io->heartbeat_timer)
    {
        // reset
        wtimerReset(io->heartbeat_timer, (uint32_t) interval_ms);
    }
    else
    {
        // add
        io->heartbeat_timer           = wtimerAdd(io->loop, __heartbeat_timer_cb, (uint32_t) interval_ms, INFINITE);
        if (io->heartbeat_timer != NULL)
        {
            io->heartbeat_timer->privdata = io;
        }
    }
    io->heartbeat_interval = interval_ms;
    io->heartbeat_fn       = fn;
}

//-----------------iobuf---------------------------------------------

size_t wioGetWriteBufSize(wio_t *io)
{
    assert(! io->detached);
    return io->closed ? 0 : io->write_budget.used.bytes;
}

size_t wioGetWriteCharge(const wio_t *io)
{
    assert(! io->detached);
    return io->write_budget.used.charge;
}

int wioReadOnce(wio_t *io)
{
    int result = wioReadStart(io);
    if (result == 0)
        io->read_flags |= WIO_READ_ONCE;
    return result;
}

//-----------------upstream---------------------------------------------
// void wio_read_upstream(wio_t* io) {
//     wio_t* upstream_io = io->upstream_io;
//     if (upstream_io) {
//         wioRead(io);
//         wioRead(upstream_io);
//     }
// }

// void wio_read_upstream_on_write_complete(wio_t* io, const void* buf, int writebytes) {
//     wio_t* upstream_io = io->upstream_io;
//     if (upstream_io && wioCheckWriteComplete(io)) {
//         wioSetCallBackWrite(io, NULL);
//         wioRead(upstream_io);
//     }
// }

// void wio_write_upstream(wio_t* io, void* buf, int bytes) {
//     wio_t* upstream_io = io->upstream_io;
//     if (upstream_io) {
//         int nwrite = wioWrite(upstream_io, buf, bytes);
//         // if (!wioCheckWriteComplete(upstream_io)) {
//         if (nwrite >= 0 && nwrite < bytes) {
//             wioReadStop(io);
//             wioSetCallBackWrite(upstream_io, wio_read_upstream_on_write_complete);
//         }
//     }
// }
// void wio_setup_upstream(wio_t* restrict io1, wio_t* restrict io2) {
//     io1->upstream_io = io2;
//     io2->upstream_io = io1;
// }

// wio_t* wio_get_upstream(wio_t* io) {
//     return io->upstream_io;
// }

// wio_t* wio_setup_tcp_upstream(wio_t* io, const char* host, int port) {
//     wio_t* upstream_io = wioCreateSocket(io->loop, host, port, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
//     if (upstream_io == NULL) return NULL;
//     // #if defined(OS_LINUX) && defined(HAVE_PIPE)
//     //     wio_setup_upstream_splice(io, upstream_io);
//     // #else
//     wio_setup_upstream(io, upstream_io);
//     // #endif

//     wioSetCallBackRead(io, wio_write_upstream);
//     wioSetCallBackRead(upstream_io, wio_write_upstream);

//     wioSetCallBackClose(io, wio_close_upstream);
//     wioSetCallBackClose(upstream_io, wio_close_upstream);
//     wioSetCallBackConnect(upstream_io, wio_read_upstream);
//     wioConnect(upstream_io);
//     return upstream_io;
// }

// wio_t* wio_setup_udp_upstream(wio_t* io, const char* host, int port) {
//     wio_t* upstream_io = wioCreateSocket(io->loop, host, port, WIO_TYPE_UDP, WIO_CLIENT_SIDE);
//     if (upstream_io == NULL) return NULL;
//     wio_setup_upstream(io, upstream_io);
//     wioSetCallBackRead(io, wio_write_upstream);
//     wioSetCallBackRead(upstream_io, wio_write_upstream);
//     wio_read_upstream(io);
//     return upstream_io;
// }
