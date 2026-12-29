#include "structure.h"

#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"

#if defined(UDPCONNECTOR_TEST_HOOKS)
bool g_udpconnector_test_interface_fallback;
#endif

static int createAndBindSocket(int family, const udpconnector_tstate_t *ts)
{
    assert(family == AF_INET || family == AF_INET6);
    sockaddr_u  host_addr    = {0};
    const char *bind_address = ts->source_ip != NULL ? ts->source_ip : (family == AF_INET6 ? "::" : "0.0.0.0");
    if (sockaddrSetIpAddressPort(&host_addr, bind_address, 0) != 0 || host_addr.sa.sa_family != family)
    {
        LOGE("UdpConnector: cannot bind source address %s for destination family %d", bind_address, family);
        return -1;
    }

    bool bind_device = socketOptionBindToDeviceSupported();
#if defined(UDPCONNECTOR_TEST_HOOKS)
    bind_device = bind_device && ! g_udpconnector_test_interface_fallback;
#endif
    if (ts->interface_name != NULL && ! bind_device)
    {
        // The interface's IPv4 address is the only binding available here.
        // An explicit source must satisfy both constraints.
        ip4_addr_t ip;
        if (family != AF_INET || ! getInterfaceIp(ts->interface_name, &ip, sizeof(ip)) || ip4AddrGetU32(&ip) == 0)
        {
            LOGE(
                "UdpConnector: no usable IPv4 bind address for interface %s and family %d", ts->interface_name, family);
            return -1;
        }
        if (host_addr.sin.sin_addr.s_addr != INADDR_ANY && host_addr.sin.sin_addr.s_addr != ip4AddrGetU32(&ip))
        {
            LOGE("UdpConnector: source-ip does not match the bind address of interface %s", ts->interface_name);
            return -1;
        }
        host_addr.sin.sin_addr.s_addr = ip4AddrGetU32(&ip);
    }

    int sockfd = socketToFd(socket(family, SOCK_DGRAM, 0));
    if (sockfd < 0)
    {
        LOGE("UdpConnector: socket fd < 0");
        return -1;
    }
    if (! socketOptionApplySendBuffer(sockfd, ts->send_buffer_size))
    {
        LOGE("UdpConnector: set socket send buffer failed");
        closesocket(sockfd);
        return -1;
    }
    if (! socketOptionApplyRecvBuffer(sockfd, ts->recv_buffer_size))
    {
        LOGE("UdpConnector: set socket recv buffer failed");
        closesocket(sockfd);
        return -1;
    }

    if (bind_device && socketOptionBindToDevice(sockfd, ts->interface_name) != 0)
    {
        LOGE("UdpConnector: setsockopt SO_BINDTODEVICE error");
        closesocket(sockfd);
        return -1;
    }

    if (egressPinApply(sockfd, family, ts->interface_name) != 0)
    {
        LOGE("UdpConnector: egress pin failed");
        closesocket(sockfd);
        return -1;
    }

    if (ts->fwmark >= 0 && socketOptionSetFwMark(sockfd, ts->fwmark) != 0)
    {
        LOGE("UdpConnector: setsockopt SO_MARK error");
        closesocket(sockfd);
        return -1;
    }

    if (bind(sockfd, &host_addr.sa, sockaddrLen(&host_addr)) < 0)
    {
        LOGE("UdpConnector: UDP bind failed");
        closesocket(sockfd);
        return -1;
    }

    return sockfd;
}

wio_t *udpconnectorOpenSocket(udpconnector_lstate_t *ls, int family)
{
    const int fd = createAndBindSocket(family, tunnelGetState(ls->tunnel));
    if (fd < 0)
        return NULL;

    wio_t *io = wioGet(getWorkerLoop(lineGetWID(ls->line)), fd);
    if (io == NULL)
    {
        closesocket(fd);
        return NULL;
    }

    // Failed initial registration consumes the adopted WIO.
    if (wioRead(io) != 0)
        return NULL;

    weventSetUserData(io, ls);
    wioSetCallBackRead(io, udpconnectorOnSocketRecvFrom);
    wioSetCallBackClose(io, udpconnectorOnSocketClose);
    return io;
}

static bool acceptsSender(const udpconnector_lstate_t *ls, const wio_t *io, const sockaddr_u *sender)
{
    const int family = sender->sa.sa_family;
    if ((family != AF_INET && family != AF_INET6) || udpconnectorSocket(ls, family) != io)
        return false;

    for (uint32_t i = 0; i < ls->target_count; ++i)
    {
        const udpconnector_target_t *target = &ls->targets[i];
        const sockaddr_u            *peer   = &target->addr;
        if (! target->used || peer->sa.sa_family != family)
            continue;
        if (family == AF_INET)
        {
            if (peer->sin.sin_port == sender->sin.sin_port && sockaddrCmpIPV4(peer, sender))
                return true;
        }
        else if (peer->sin6.sin6_port == sender->sin6.sin6_port &&
                 peer->sin6.sin6_scope_id == sender->sin6.sin6_scope_id &&
                 memoryCompare(&peer->sin6.sin6_addr, &sender->sin6.sin6_addr, sizeof(peer->sin6.sin6_addr)) == 0)
            return true;
    }
    return false;
}

typedef struct
{
    wio_t  *io;
    sbuf_t *buf;
} connector_input_t;

static void receiveDatagram(void *context)
{
    const connector_input_t *input = context;
    wio_t                   *io    = input->io;
    udpconnector_lstate_t   *ls    = weventGetUserdata(io);
    line_t   *line = ls->line;
    tunnel_t *t    = ls->tunnel;
    if (! tunnelCanSend(t, line, false) || ! acceptsSender(ls, io, wioGetPeerAddrU(io)))
    {
        lineReuseBuffer(line, input->buf);
        return;
    }
    udpIngressReceive(
        &ls->ingress, line, t, false, input->buf, ls->idle_handle, kUdpKeepExpireTime, tunnelPrevDownstreamPayload);
}

void udpconnectorOnSocketRecvFrom(wio_t *io, sbuf_t *buf)
{
    udpconnector_lstate_t *ls = weventGetUserdata(io);
    assert(ls && (ls->v4 == io || ls->v6 == io));
    buffer_pool_t    *pool  = wloopGetBufferPool(weventGetLoop(io));
    connector_input_t input = {.io = io, .buf = buf};
    // Admission enforces the closing deadline even for a paused receiver.
    if (udpconnectorLineWorker(ls->tunnel, ls->line)->quiescing ||
        ! tunnelRunRoot(ls->tunnel, ls->line, receiveDatagram, &input))
        bufferpoolReuseBuffer(pool, buf);
}

void udpconnectorProgress(tunnel_t *t, line_t *line)
{
    udpconnector_lstate_t *ls = lineGetState(line, t);
    if (udpconnectorLineWorker(t, line)->quiescing || ! tunnelCanSend(t, line, false))
    {
        udpIngressDrop(&ls->ingress, line, t);
        return;
    }
    udpIngressDeliver(&ls->ingress, line, t, tunnelPrevDownstreamPayload);
}

void udpconnectorOnSocketClose(wio_t *io)
{
    udpconnector_lstate_t *ls = weventGetUserdata(io);
    assert(ls && lineIsOnCurrentWorker(ls->line));
    assert(ls->v4 == io || ls->v6 == io);

    // This WIO is already terminal. Detach the other family before
    // requesting close, even if dispatch will defer slot cleanup.
    weventSetUserData(io, NULL);
    wioSetCallBackRead(io, NULL);
    if (ls->v4 == io)
        ls->v4 = NULL;
    else
        ls->v6 = NULL;
    udpconnectorRetire(ls);
}
