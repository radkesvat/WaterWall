#include "iowatcher.h"
#include "splice_buffer.h"
#include "udp_send.h"
#include "wloop_internal.h"
#ifndef EVENT_IOCP
#include "loggers/internal_logger.h"
#include "werr.h"
#include "wevent.h"
#include "wsocket.h"
#ifdef OS_WIN
#include "udp_pktinfo_win.h"
#else
#include "udp_pktinfo_posix.h"
#endif
#if WW_HAVE_SPLICE || defined(OS_LINUX)
#include <sys/ioctl.h>
#endif

static void __read_cb(wio_t *io, sbuf_t *buf)
{
    // printd("> %.*s\n", readbytes, buf);
    io->last_read_hrtime = io->loop->cur_hrtime;
    wioHandleRead(io, buf);
}

static void __write_cb(wio_t *io)
{
    // printd("< %.*s\n", writebytes, buf);
    io->last_write_hrtime = io->loop->cur_hrtime;
    wloopInvokeWriteCallback(io);
}

static void nio_accept(wio_t *io)
{
    // printd("nio_accept listenfd=%d\n", wioGetFD(io));
    int       connfd = 0, err = 0, accept_cnt = 0;
    socklen_t addrlen;
    wio_t    *connio = NULL;
    while (accept_cnt++ < 16 && (io->events & WW_READ) != 0)
    {
        addrlen = sizeof(sockaddr_u);
        connfd  = socketToFd(accept(wioGetFD(io), io->peeraddr, &addrlen));
        if (connfd < 0)
        {
            err = socketERRNO();
            if (err == EAGAIN || err == EINTR)
            {
                return;
            }
            else
            {
                io->error = err;
                goto accept_error;
            }
        }
        addrlen = sizeof(sockaddr_u);
        getsockname(connfd, io->localaddr, &addrlen);
        connio = wioGet(io->loop, connfd);
        if (UNLIKELY(connio == NULL))
        {
            closesocket(connfd);
            continue;
        }
        // NOTE: inherit from listenio
        connio->accept_cb = io->accept_cb;
        connio->userdata  = io->userdata;

        wioAcceptCallBack(connio);
    }
    return;

accept_error:
    wloge("accept failed; listener remains open (fd=%d, error=%d: %s)",
          wioGetFD(io),
          io->error,
          socketStrError(io->error));
}

static void nio_connect(wio_t *io, bool pending)
{
    // A readiness notification can mean success or failure. Preserve the
    // actual dial error before getpeername can report only ENOTCONN. An
    // immediate connect already succeeded before its copied event was posted.
    if (pending && io->io_type == WIO_TYPE_TCP)
    {
        int       error = 0;
        socklen_t size  = sizeof(error);
        if (getsockopt(wioGetFD(io), SOL_SOCKET, SO_ERROR, (char *) &error, &size) < 0)
        {
            wioCloseWithError(io, socketERRNO());
            return;
        }
        if (error != 0)
        {
            wlogw("connfd=%d connect error: %s:%d", wioGetFD(io), socketStrError(error), error);
            wioFailConnect(io, error);
            return;
        }
    }
    socklen_t addrlen = sizeof(sockaddr_u);
    if (getpeername(wioGetFD(io), io->peeraddr, &addrlen) < 0)
    {
        const int error = socketERRNO();
        wlogw("connfd=%d getpeername error: %s:%d", wioGetFD(io), socketStrError(error), error);
        wioCloseWithError(io, error);
        return;
    }
    addrlen = sizeof(sockaddr_u);
    getsockname(wioGetFD(io), io->localaddr, &addrlen);
    wioConnectCallBack(io);
}

static void nio_connect_event_cb(wevent_t *ev)
{
    wio_t *io = wioResolveDeferredEvent(ev);
    if (io != NULL)
    {
        nio_connect(io, false);
    }
}

static int nio_connect_async(wio_t *io)
{
    wevent_t ev = wioMakeDeferredEvent(io, nio_connect_event_cb);
    return wloopPostEvent(io->loop, &ev) ? 0 : -1;
}

#ifdef OS_UNIX
bool wioEnableDatagramLocalAddress(wio_t *io)
{
    wioRequireAttached(io);
    assert(io->io_type == WIO_TYPE_UDP);
    int level;
    int option;
    switch (io->localaddr->sa_family)
    {
    case AF_INET:
        level = IPPROTO_IP;
#if defined(IP_RECVDSTADDR) && defined(IP_SENDSRCADDR)
        option = IP_RECVDSTADDR;
#elif defined(IP_RECVPKTINFO) && defined(IP_PKTINFO)
        option = IP_RECVPKTINFO;
#elif defined(IP_PKTINFO)
        option = IP_PKTINFO;
#else
        errno = ENOPROTOOPT;
        return false;
#endif
        break;
    case AF_INET6:
        level = IPPROTO_IPV6;
#if defined(IPV6_RECVPKTINFO) && defined(IPV6_PKTINFO)
        option = IPV6_RECVPKTINFO;
#elif defined(OS_CYGWIN) && defined(IPV6_PKTINFO)
        option = IPV6_PKTINFO;
#else
        errno = ENOPROTOOPT;
        return false;
#endif
        break;
    default:
        errno = EAFNOSUPPORT;
        return false;
    }

    const int enabled = 1;
    if (setsockopt(wioGetFD(io), level, option, &enabled, sizeof(enabled)) != 0)
        return false;
#if defined(OS_LINUX) && defined(IP_PKTINFO)
    /* Mapped IPv4 on a dual-stack socket also needs the IPv4 local unicast address. */
    if (level == IPPROTO_IPV6 && setsockopt(wioGetFD(io), IPPROTO_IP, IP_PKTINFO, &enabled, sizeof(enabled)) != 0)
        return false;
#endif
    io->udp_track_local_address = true;
    return true;
}

static sockaddr_u nioLocalIPv4(const sockaddr_u *bound, struct in_addr address)
{
    sockaddr_u local = *bound;
    if (bound->sa.sa_family == AF_INET6)
    {
        /* Keep both endpoints in the dual-stack socket's mapped-v4 representation. */
        local.sin6.sin6_addr = (struct in6_addr) {.s6_addr = {[10] = 0xff, [11] = 0xff}};
        memcpy(&local.sin6.sin6_addr.s6_addr[12], &address, sizeof(address));
    }
    else
        local.sin.sin_addr = address;
    return local;
}

/* Linux and illumos can supply a unicast reply source distinct from the on-wire destination. */
static bool nioSetDatagramIPv4Addresses(wio_t *io, struct in_addr destination, struct in_addr source, bool group)
{
    if (destination.s_addr == INADDR_ANY)
        return false;
    group           = group || udpIPv4GroupAddress(destination);
    bool has_source = source.s_addr != INADDR_ANY && ! udpIPv4GroupAddress(source) &&
                      ! (group && source.s_addr == destination.s_addr);
    if (! has_source && ! group)
        return false;

    io->udp_local_address = nioLocalIPv4(wioGetLocaladdrU(io), destination);
    io->udp_reply_address = has_source ? nioLocalIPv4(wioGetLocaladdrU(io), source) : (sockaddr_u) {0};
    return true;
}

static bool nioReadDatagramAddresses(wio_t *io, struct msghdr *msg)
{
    bool group = false;
#ifdef MSG_BCAST
    group = (msg->msg_flags & MSG_BCAST) != 0;
#endif
#ifdef MSG_MCAST
    group = group || (msg->msg_flags & MSG_MCAST) != 0;
#endif
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL; cmsg = CMSG_NXTHDR(msg, cmsg))
    {
#if defined(IP_RECVDSTADDR) && defined(IP_SENDSRCADDR)
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_RECVDSTADDR &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_addr)))
        {
            struct in_addr destination;
            memcpy(&destination, CMSG_DATA(cmsg), sizeof(destination));
            return nioSetDatagramIPv4Addresses(io, destination, destination, group);
        }
#elif defined(IP_PKTINFO)
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo)))
        {
            struct in_pktinfo info;
            memcpy(&info, CMSG_DATA(cmsg), sizeof(info));
#if (defined(OS_LINUX) && ! defined(OS_CYGWIN)) || defined(OS_SOLARIS)
            return nioSetDatagramIPv4Addresses(io, info.ipi_addr, info.ipi_spec_dst, group);
#else
            return nioSetDatagramIPv4Addresses(io, info.ipi_addr, info.ipi_addr, group);
#endif
        }
#endif
#ifdef IPV6_PKTINFO
        if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo)))
        {
            struct in6_pktinfo info;
            memcpy(&info, CMSG_DATA(cmsg), sizeof(info));
            if (IN6_IS_ADDR_V4MAPPED(&info.ipi6_addr))
            {
#if defined(OS_LINUX) && ! defined(OS_CYGWIN) && defined(IP_PKTINFO)
                continue; /* IPv4 packet info includes both the destination and the reply source. */
#else
                struct in_addr destination;
                memcpy(&destination, &info.ipi6_addr.s6_addr[12], sizeof(destination));
                return nioSetDatagramIPv4Addresses(io, destination, destination, group);
#endif
            }
            if (IN6_IS_ADDR_UNSPECIFIED(&info.ipi6_addr))
                return false;
            sockaddr_u local     = *wioGetLocaladdrU(io);
            local.sin6.sin6_addr = info.ipi6_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&info.ipi6_addr) || IN6_IS_ADDR_MULTICAST(&info.ipi6_addr))
                local.sin6.sin6_scope_id = info.ipi6_ifindex;
            io->udp_local_address = local;
            io->udp_reply_address = group || IN6_IS_ADDR_MULTICAST(&info.ipi6_addr) ? (sockaddr_u) {0} : local;
            return true;
        }
#endif
    }
    return false;
}
#endif

static int __nio_read_udp(wio_t *io, void *buf, unsigned int len)
{
#ifdef OS_WIN
    if (io->udp_track_local_address)
        return udpWinReadDatagram(io, buf, len);
    socklen_t addrlen = sizeof(sockaddr_u);
    return recvfrom(wioGetFD(io), buf, (size_t) len, 0, io->peeraddr, &addrlen);
#else
#if defined(OS_LINUX) && ! defined(OS_CYGWIN) && defined(MSG_TRUNC)
    const int flags = MSG_TRUNC;
#else
    if (! io->udp_track_local_address)
    {
        socklen_t addrlen = sizeof(sockaddr_u);
        return recvfrom(wioGetFD(io), buf, (size_t) len, 0, io->peeraddr, &addrlen);
    }
    const int flags = 0;
#endif
    struct iovec  iov = {.iov_base = buf, .iov_len = (size_t) len};
    struct msghdr msg = {.msg_name = io->peeraddr, .msg_namelen = sizeof(sockaddr_u), .msg_iov = &iov, .msg_iovlen = 1};
    udp_packet_control_t control;
    if (io->udp_track_local_address)
    {
        io->udp_local_address.sa.sa_family = AF_UNSPEC;
        io->udp_reply_address.sa.sa_family = AF_UNSPEC;
        msg.msg_control                    = control.bytes;
        msg.msg_controllen                 = sizeof(control.bytes);
    }
    ssize_t nread = recvmsg(wioGetFD(io), &msg, flags);
    if (nread < 0)
    {
        return -1;
    }

    if ((msg.msg_flags & MSG_TRUNC) != 0 || nread > (ssize_t) len)
    {
        char localaddrstr[SOCKADDR_STRLEN] = {0};
        char peeraddrstr[SOCKADDR_STRLEN]  = {0};
        LOGW("UDP datagram too large for read buffer, dropped: packet_size=%lld buffer_size=%u [%s] <= [%s]",
             LLD(nread),
             len,
             SOCKADDR_STR(io->localaddr, localaddrstr),
             SOCKADDR_STR(io->peeraddr, peeraddrstr));
        return kNioReadDropped;
    }

    if (io->udp_track_local_address)
    {
        if ((msg.msg_flags & MSG_CTRUNC) != 0 || ! nioReadDatagramAddresses(io, &msg))
            return kNioReadDropped;
    }
    return (int) nread;
#endif
}

static int __nio_read(wio_t *io, void *buf, unsigned int len)
{
    int nread = 0;
    switch (io->io_type)
    {

    case WIO_TYPE_TCP:

        nread = recv(wioGetFD(io), buf, (size_t) len, 0);
        break;
    case WIO_TYPE_UDP: // udp can also be more than 1472 bytes
        nread = __nio_read_udp(io, buf, len);
        break;
    case WIO_TYPE_IP: {
        socklen_t addrlen = sizeof(sockaddr_u);
        nread             = recvfrom(wioGetFD(io), buf, (size_t) len, 0, io->peeraddr, &addrlen);
    }
    break;
    default:
        nread = read(wioGetFD(io), buf, len);
        break;
    }
    // wlogd("read retval=%d", nread);
    return nread;
}

static int __nio_write(wio_t *io, const void *buf, int len, bool more)
{
    int nwrite = 0;
    switch (io->io_type)
    {
    case WIO_TYPE_TCP: {
        int flag = 0;
#ifdef MSG_NOSIGNAL
        flag |= MSG_NOSIGNAL;
#endif
#ifdef MSG_MORE
        if (more)
        {
            flag |= MSG_MORE;
        }
#else
        discard more;
#endif
        nwrite = send(wioGetFD(io), buf, (size_t) len, flag);
    }
    break;
    case WIO_TYPE_UDP:
    case WIO_TYPE_IP:
        nwrite = sendto(wioGetFD(io), buf, (size_t) len, 0, io->peeraddr, SOCKADDR_LEN(io->peeraddr));
        break;
    default:
        nwrite = write(wioGetFD(io), buf, (size_t) len);
        break;
    }
    // wlogd("write retval=%d", nwrite);
    return nwrite;
}

// Return actual progress even when the body write fails after sending a prefix.
static int nioWriteBuffer(wio_t *io, sbuf_t *buf, bool more_after, int *error)
{
    *error = 0;
#if WW_HAVE_SPLICE
    if (sbufIsSplice(buf))
    {
        const sbuf_read_view_t view    = sbufGetResidentView(buf);
        const uint32_t         prefix  = (uint32_t) view.length;
        const uint32_t         body    = sbufGetLength(buf) - prefix;
        int                    written = 0;
        if (prefix != 0)
        {
            // The private pipe already holds the body that follows this prefix.
            written = __nio_write(io, view.data, (int) prefix, body != 0 || more_after);
            if (written < 0)
            {
                *error = socketERRNO();
                return written;
            }
            if ((uint32_t) written < prefix)
            {
                return written;
            }
        }
        if (body != 0)
        {
            splice_buffer_metadata_t metadata = sbufSpliceMetadata(buf);
            if (UNLIKELY(metadata.pipefd[0] < 0))
            {
                LOGF("nioWriteBuffer: splice descriptor pipe must already be initialized");
                abortProgramNow(1);
            }
            const unsigned int flags = SPLICE_F_NONBLOCK | (more_after ? SPLICE_F_MORE : 0);
            const ssize_t      moved = splice(metadata.pipefd[0], NULL, wioGetFD(io), NULL, body, flags);
            if (moved <= 0)
            {
                *error = moved < 0 ? errno : EPIPE;
                return written != 0 ? written : -1;
            }
            written += (int) moved;
        }
        return written;
    }
#endif
    const int written = __nio_write(io, sbufGetRawPtr(buf), (int) sbufGetLength(buf), more_after);
    if (written < 0)
    {
        *error = socketERRNO();
    }
    return written;
}

static void nioConsumeWrittenBuffer(sbuf_t *buf, uint32_t bytes)
{
    if (sbufIsSplice(buf))
    {
        const uint32_t prefix = min(bytes, sbufGetResidentPrefixLength(buf));
        sbufShiftRight(buf, prefix);
        sbufSpliceConsumeBody(buf, bytes - prefix);
    }
    else
    {
        sbufShiftRight(buf, bytes);
    }
}

static sbuf_t *nioGetOrdinaryReadBuffer(wio_t *io, bool wake_reader)
{
    buffer_pool_t *pool = io->loop->bufpool;
    if (wake_reader)
    {
        // eventfd requires an eight-byte read. Pipes and socketpairs carry one wake byte.
        return bufferpoolGetBestFit(pool, sizeof(uint64_t), 0);
    }
    switch (io->io_type)
    {
    case WIO_TYPE_TCP:
        return wioGetTcpReadBuffer(io);
    case WIO_TYPE_UDP:
#if defined(OS_LINUX)
    {
        int queued_bytes = 0;
        if (ioctl(wioGetFD(io), FIONREAD, &queued_bytes) == 0 && queued_bytes > 0)
        {
            // UDP must fit the entire next datagram.
            return bufferpoolGetBestFit(pool, queued_bytes, bufferpoolGetLargeBufferPadding(pool));
        }
        // A failed/zero hint still needs a receive: empty UDP and transient readiness are distinct.
    }
#endif
        return bufferpoolGetLargeBuffer(pool);
    case WIO_TYPE_IP:
        return bufferpoolGetSmallBuffer(pool);
    default:
        return bufferpoolGetLargeBuffer(pool);
    }
}

static void checkPausedTcpEOF(wio_t *io)
{
    char      byte;
    const int result = recv(wioGetFD(io), &byte, 1, MSG_PEEK);
    if (result > 0)
    {
        // The socket stays readable until Resume. Stop watching to avoid spinning.
        discard wioReadStop(io);
        return;
    }
    if (result == 0)
    {
        wioHandleReadEOF(io);
        return;
    }
    const int error = socketERRNO();
#ifdef OS_WIN
    if (error == WSAEWOULDBLOCK || error == WSAEINTR)
#else
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR)
#endif
        return;
    io->error = error;
    wioClose(io);
}

static void nio_read(wio_t *io)
{
    if (io->read_flags & WIO_READ_WATCH_EOF)
    {
        checkPausedTcpEOF(io);
        return;
    }
    // printd("nio_read fd=%d\n", wioGetFD(io));
    int nread = 0;
    int err   = 0;
    //  read:;

    const bool wake_reader = wloopIOIsWakeReader(io);
    sbuf_t    *buf;

#if WW_HAVE_SPLICE
    if (io->io_type == WIO_TYPE_TCP && wioIsSpliceEnabled(io))
    {
        buffer_pool_t *pool       = io->loop->bufpool;
        const uint32_t read_limit = bufferpoolGetSplicePayloadLimit(pool);
        assert(read_limit > 0);
        buf = bufferpoolGetSpliceBuffer(pool);
        if (UNLIKELY(buf == NULL))
        {
            // No socket bytes were consumed; use ordinary storage for this delivery.
            goto read_ordinary;
        }
        const splice_buffer_metadata_t metadata = sbufSpliceMetadata(buf);
        ssize_t                        moved;
        do
        {
            moved = splice(wioGetFD(io), NULL, metadata.pipefd[1], NULL, read_limit, SPLICE_F_NONBLOCK);
        } while (moved < 0 && errno == EINTR);
        if (moved <= 0)
        {
            err = moved < 0 ? socketERRNO() : 0;
            bufferpoolReuseBuffer(pool, buf);
            // TCP urgent data can stop splice even when recv can progress. A FIN at
            // that boundary can also make splice return zero before ordinary EOF.
            if (moved == 0 || err == EAGAIN)
                goto read_ordinary;
            LOGE("read fd=%d splice error: %s:%d", wioGetFD(io), socketStrError(err), err);
            io->error = err;
            goto read_error;
        }

        // Only bytes already held in this private pipe become visible to the callback.
        buf->capacity = (uint32_t) sbufGetInitialHeadroom(buf) + (uint32_t) moved;
        sbufSetLength(buf, moved);
        __read_cb(io, buf);
        // Ownership transferred. The callback may have retired the source.
        return;
    }
read_ordinary:
#endif

    buf = nioGetOrdinaryReadBuffer(io, wake_reader);

    unsigned int available = sbufGetWritableCapacity(buf);
    assert(available > 0);

    nread = __nio_read(io, sbufGetMutablePtr(buf), available);

    if (nread == kNioReadDropped)
    {
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        return;
    }

    // printd("read retval=%d\n", nread);
    if (nread < 0)
    {
        err = socketERRNO();
        if (err == EAGAIN || err == EINTR)
        {
            // goto read_done;
            bufferpoolReuseBuffer(io->loop->bufpool, buf);
            return;
        }
        else if (err == EMSGSIZE)
        {
            // ignore
            bufferpoolReuseBuffer(io->loop->bufpool, buf);
            return;
        }
        else
        {
            // printError("read");
            LOGE("read fd=%d error: %s:%d", wioGetFD(io), socketStrError(err), err);
            bufferpoolReuseBuffer(io->loop->bufpool, buf);
            io->error = err;
            goto read_error;
        }
    }
    if (UNLIKELY(nread == 0 && (io->io_type & WIO_TYPE_SOCK_DGRAM) == 0))
    {
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        if (wake_reader)
            wioClose(io);
        else
            wioHandleReadEOF(io);
        return;
    }
    // printf("%d \n",nread);

    if (io->io_type == WIO_TYPE_TCP && ! wake_reader)
        wioUpdateTcpReadCapacity(io, (uint32_t) nread, available);
    sbufSetLength(buf, min(available, (uint32_t) nread));
    __read_cb(io, buf);
    // user consumed buffer
    return;
read_error:
    if (wake_reader || (io->io_type & WIO_TYPE_SOCK_STREAM))
    {
        wioClose(io);
    }
}

int wioBackendTryWrite(wio_t *io, sbuf_t *buf, bool more_after)
{
    int       error;
    const int written = nioWriteBuffer(io, buf, more_after, &error);
    if (written > 0)
        nioConsumeWrittenBuffer(buf, (uint32_t) written);
#ifdef OS_WIN
    if (error == WSAEWOULDBLOCK || error == WSAEINTR)
#else
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR)
#endif
        return max(written, 0); // A splice prefix may already have been sent.
    if (UNLIKELY(error != 0 || written == 0))
    {
        io->error = error != 0 ? error : EPIPE;
        wloge(
            "socket write failed (fd=%d, remaining_bytes=%zu, error=%d)", wioGetFD(io), sbufGetLength(buf), io->error);
        return -1;
    }
    return written;
}

static void nio_write(wio_t *io)
{
    // A callback can append output. Capture a bounded prefix. Write readiness
    // stays armed for both a short write and a voluntary yield.
    enum
    {
        kWriteTurnEntries = 64,
        kWriteTurnBytes   = 1U << 20
    };
    const size_t count = min((size_t) write_queue_size(&io->write_queue), kWriteTurnEntries);
    size_t       bytes = 0;
    for (size_t i = 0; i < count && bytes < kWriteTurnBytes; ++i)
    {
        const wio_write_t item     = *write_queue_front(&io->write_queue);
        const size_t      len      = sbufGetLength(item.buf);
        const int         written  = wioBackendTryWrite(io, item.buf, io->write_budget.used.bytes > len);
        const size_t      consumed = len - sbufGetLength(item.buf);
        const bool        complete = consumed == len;
        io->write_started          = ! complete;
        bufferbudgetRelease(&io->write_budget, (buffer_budget_cost_t) {consumed, complete ? item.charge : 0});
        if (UNLIKELY(written < 0))
        {
            if (io->io_type & WIO_TYPE_SOCK_STREAM)
                wioClose(io);
            return;
        }
        if (written == 0)
            return;
        if (complete)
        {
            write_queue_pop_front(&io->write_queue);
            bufferpoolReuseBuffer(io->loop->bufpool, item.buf);
        }
        bytes += consumed;
        __write_cb(io);
        if (io->closed || ! complete)
            return;
    }
    if (write_queue_is_empty(&io->write_queue))
    {
        wioDel(io, WW_WRITE);
        if (wioIsDraining(io))
            wioClose(io);
    }
}

static void wio_handle_events(wio_t *io)
{
    assert(io->pending && wloopCurrentThreadInNormalCallback(io->loop));
    if ((io->events & WW_READ) && (io->revents & WW_READ))
    {
        if (io->accept_mode)
        {
            nio_accept(io);
        }
        else
        {
            nio_read(io);
        }
    }

    // A read callback can retire the socket before its write-ready side.
    if (! io->closed && (io->events & WW_WRITE) && (io->revents & WW_WRITE))
    {
        if (io->connecting)
        {
            if (write_queue_is_empty(&io->write_queue))
                wioDel(io, WW_WRITE);
            nio_connect(io, true);
        }
        else
        {
            nio_write(io);
        }
    }

    io->revents = 0;
}

int wioAccept(wio_t *io)
{
    wioRequireAttached(io);
    if (io->closed || wioIsDraining(io))
        return -1;
    io->accept_mode = 1;
    int add_error   = wioAdd(io, wio_handle_events, WW_READ);
    if (UNLIKELY(add_error != 0))
    {
        io->accept_mode = 0;
        wioClose(io);
    }
    return add_error;
}

int wioConnect(wio_t *io)
{
    wioRequireAttached(io);
    if (io->closed || wioIsDraining(io))
        return -1;
    if (! io->loop->normal_admission_open)
    {
        io->error = ECANCELED;
        wioClose(io);
        return -1;
    }
    const int ret   = connect(wioGetFD(io), io->peeraddr, SOCKADDR_LEN(io->peeraddr));
    const int error = ret < 0 ? socketERRNO() : 0;
#ifdef OS_WIN
    if (ret < 0 && error != WSAEWOULDBLOCK)
#else
    if (ret < 0 && error != EINPROGRESS)
#endif
    {
        wioFailConnect(io, error);
        return ret;
    }
    if (ret == 0)
    {
        // The socket is usable only after its owner receives the completion.
        io->connecting = io->io_type == WIO_TYPE_TCP;
        if (UNLIKELY(nio_connect_async(io) != 0))
        {
            wioCloseWithError(io, ECANCELED);
            return -1;
        }
        return 0;
    }
    int timeout       = io->connect_timeout ? io->connect_timeout : WIO_DEFAULT_CONNECT_TIMEOUT;
    io->connect_timer = wtimerAdd(io->loop, wioConnectTimeout, (uint32_t) timeout, 1);
    if (UNLIKELY(io->connect_timer == NULL))
    {
        io->error = ECANCELED;
        wioClose(io);
        return -1;
    }
    io->connect_timer->privdata = io;
    io->connecting              = 1;
    int add_error               = wioAdd(io, wio_handle_events, WW_WRITE);
    if (UNLIKELY(add_error != 0))
    {
        io->connecting = 0;
        wioClose(io);
    }
    return add_error;
}

int wioRead(wio_t *io)
{
    wioRequireAttached(io);
    if (io->closed || wioIsDraining(io) || (io->read_eof && (io->io_type & WIO_TYPE_SOCK_STREAM)))
        return -1;
    io->read_flags &= ~(uint32_t) WIO_READ_WATCH_EOF;
    assert(io->loop->bufpool != NULL);
    int add_error = wioAdd(io, wio_handle_events, WW_READ);
    if (UNLIKELY(add_error != 0))
    {
        wioCloseWithError(io, add_error < 0 ? -add_error : add_error);
    }
    return add_error;
}

// A transient sendto failure means the datagram is dropped, not retried.
static bool nio_sendto_error_is_transient(int err)
{
    if (err == EAGAIN || err == EINTR)
    {
        return true;
    }
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
    if (err == EWOULDBLOCK)
    {
        return true;
    }
#endif
#ifdef ENOBUFS
    if (err == ENOBUFS)
    {
        return true;
    }
#endif
#ifdef WSAENOBUFS
    if (err == WSAENOBUFS)
    {
        return true;
    }
#endif
    return false;
}

int wioBackendWriteDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local_addr)
{
    if (sbufIsSplice(buf) && io->io_type != WIO_TYPE_UDP)
    {
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        io->error = EINVAL;
        return -1;
    }
    int len = (int) sbufGetLength(buf);
    udp_send_result_t result;
    if (io->io_type == WIO_TYPE_UDP)
    {
        if (local_addr == NULL)
            result = udpSendBuffer(wioGetFD(io), io->loop->bufpool, buf, peer_addr, false);
        else
            result = udpSendBufferFrom(wioGetFD(io), io->loop->bufpool, buf, peer_addr, local_addr, false);
    }
    else
    {
        int sent = sendto(
            wioGetFD(io), (const char *) sbufGetRawPtr(buf), (size_t) len, 0, &peer_addr->sa, SOCKADDR_LEN(peer_addr));
        result = (udp_send_result_t) {.bytes = sent, .error = sent < 0 ? socketERRNO() : 0};
    }
    int nwrite = result.bytes;
    if (result.retire)
    {
        io->error = result.error;
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        return wioFailWrite(io, -1);
    }
    if (nwrite < 0)
    {
        int err = result.error;
        if (nio_sendto_error_is_transient(err))
        {
            // Drop-on-pressure policy: no logging here, the pressure path must
            // not amplify overload.
            bufferpoolReuseBuffer(io->loop->bufpool, buf);
            return kWioWriteDropped;
        }
        io->error = err;
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        return -1;
    }
    // Datagram sends are atomic: the kernel accepts the whole payload or fails.
    assert(nwrite == len);
    bufferpoolReuseBuffer(io->loop->bufpool, buf);
    // The normal phase remains stable until this owner operation returns.
    __write_cb(io);
    return nwrite;
}

int wioBackendStartWrites(wio_t *io, bool on_connect)
{
    io->write_started = ! on_connect;
    const int error   = wioAdd(io, wio_handle_events, WW_WRITE);
    if (error == 0 && on_connect)
        nio_write(io);
    return error;
}
#endif
