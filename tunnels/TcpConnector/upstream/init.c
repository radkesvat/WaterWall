#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_progress.h"

static const tcpconnector_destination_t *selectDestination(const tcpconnector_tstate_t *ts)
{
    assert(ts->destinations_count > 0 && ts->destinations_weight_total > 0);
    if (ts->destinations_count == 1)
        return ts->destinations;

    uint64_t                          pick        = fastRand64() % ts->destinations_weight_total;
    const tcpconnector_destination_t *destination = ts->destinations;
    while (pick >= destination->weight)
    {
        pick -= destination->weight;
        ++destination;
    }
    return destination;
}

static const address_context_t *selectContext(uint32_t selector, const address_context_t *constant,
                                              const address_context_t *source, const address_context_t *destination)
{
    if (selector == kDvsFirstOption)
        return source;
    if (selector == kDvsSecondOption)
        return destination;
    assert(selector == kDvsConstant);
    return constant;
}

static void applyDestination(line_t *line, const tcpconnector_destination_t *selected)
{
    const address_context_t *source      = lineGetSourceAddressContext(line);
    address_context_t       *destination = lineGetDestinationAddressContext(line);
    const address_context_t *constant    = &selected->constant_dest_addr;

    // Read both selectors before replacing the incoming destination.
    address_context_t target = {0};
    addresscontextCopy(&target, selectContext(selected->dest_addr_selected.status, constant, source, destination));
    addresscontextSetPort(&target,
                          selectContext(selected->dest_port_selected.status, constant, source, destination)->port);
    addresscontextSetOnlyProtocol(&target, IP_PROTO_TCP);
    addresscontextSetDomainStrategy(&target, selected->socket_options.domain_strategy);
    addresscontextReset(destination);
    *destination = target;
}

static const char *getSourceBindIp(const tcpconnector_socket_options_t *socket_options, char *interface_ip,
                                   size_t interface_ip_len)
{
    if (socket_options->source_ip != NULL)
    {
        return socket_options->source_ip;
    }

    if (socket_options->interface_name == NULL || socketOptionBindToDeviceSupported())
    {
        return NULL;
    }

    if (! getInterfaceIpString(socket_options->interface_name, interface_ip, interface_ip_len))
    {
        LOGE("TcpConnector: could not get interface \"%s\" ip", socket_options->interface_name);
        return NULL;
    }

    return interface_ip;
}

static bool bindSourceIpIfNeeded(int sockfd, int addr_type, const tcpconnector_socket_options_t *socket_options,
                                 int *error)
{
    char        interface_ip[INET_ADDRSTRLEN] = {0};
    const char *source_ip                     = getSourceBindIp(socket_options, interface_ip, sizeof(interface_ip));

    if (source_ip == NULL)
    {
        if (socket_options->source_ip == NULL && socket_options->interface_name != NULL &&
            ! socketOptionBindToDeviceSupported())
        {
            return false;
        }
        return true;
    }

    sockaddr_u local_addr;
    memoryZero(&local_addr, sizeof(local_addr));

    if (sockaddrSetIpAddressPort(&local_addr, source_ip, 0) != 0)
    {
        LOGE("TcpConnector: could not prepare source-ip %s", source_ip);
        return false;
    }

    if (local_addr.sa.sa_family != addr_type)
    {
        LOGE("TcpConnector: source-ip address family does not match destination address family");
        return false;
    }

    if (bind(sockfd, &local_addr.sa, sockaddrLen(&local_addr)) < 0)
    {
        *error = socketERRNO();
        LOGE("TcpConnector: refusing connection: source address bind failed (fd=%d, socket_error=%d)", sockfd, *error);
        return false;
    }

    return true;
}

static void closeBeforeAttachment(tunnel_t *t, line_t *l)
{
    // Without an answering owner, never report an undelivered upload as complete.
    if (tunnelPayloadPending(l, true))
        tunnelFailLine(t, l);
    else
        tunnelCloseFrom(t, l);
}

static void tcpconnectorBeginConnect(tunnel_t *t, line_t *l, const tcpconnector_prepared_connection_t *prepared)
{
    tcpconnector_tstate_t               *ts             = tunnelGetState(t);
    address_context_t                   *dest_ctx       = lineGetDestinationAddressContext(l);
    int                                  sockfd         = -1;
    int                                  error          = 0;
    const tcpconnector_socket_options_t *socket_options = &prepared->socket_options;

    if (! addresscontextCanConvertToSockAddr(dest_ctx) || ! addresscontextHasPort(dest_ctx))
    {
        LOGE("TcpConnector: destination address or port is not initialized");
        goto fail;
    }

    // apply free bind if needed
    if (prepared->outbound_ip_range > 0)
    {
        if (! tcpconnectorApplyFreeBindRandomDestIp(dest_ctx, prepared->outbound_ip_range))
        {
            goto fail;
        }
    }

    wloop_t *loop = getWorkerLoop(lineGetWID(l));

    assert(dest_ctx->ip_address.type == IPADDR_TYPE_V4 || dest_ctx->ip_address.type == IPADDR_TYPE_V6);
    int addr_type = dest_ctx->ip_address.type == IPADDR_TYPE_V4 ? AF_INET : AF_INET6;

    sockfd = socketToFd(socket(addr_type, SOCK_STREAM, 0));

    if (sockfd < 0)
    {
        error = socketERRNO();
        LOGE(
            "TcpConnector: refusing connection: socket creation failed (family=%d, socket_error=%d)", addr_type, error);
        goto fail;
    }

    if (socket_options->option_tcp_no_delay)
    {
        tcpNoDelay(sockfd, 1);
    }

    if (! socketOptionApplySendBuffer(sockfd, socket_options->send_buffer_size))
    {
        error = socketERRNO();
        LOGE("TcpConnector: refusing connection: SO_SNDBUF failed "
             "(fd=%d, requested_bytes=%d, socket_error=%d)",
             sockfd,
             socket_options->send_buffer_size,
             error);
        goto fail;
    }

    if (! socketOptionApplyRecvBuffer(sockfd, socket_options->recv_buffer_size))
    {
        error = socketERRNO();
        LOGE("TcpConnector: refusing connection: SO_RCVBUF failed "
             "(fd=%d, requested_bytes=%d, socket_error=%d)",
             sockfd,
             socket_options->recv_buffer_size,
             error);
        goto fail;
    }

    if (socketOptionBindToDevice(sockfd, socket_options->interface_name) != 0)
    {
        error = socketERRNO();
        LOGE("TcpConnector: refusing connection: interface bind failed (fd=%d, socket_error=%d)", sockfd, error);
        goto fail;
    }

    if (egressPinApply(sockfd, addr_type, socket_options->interface_name) != 0)
    {
        error = socketERRNO();
        LOGE("TcpConnector: refusing connection: egress pin failed (fd=%d, socket_error=%d)", sockfd, error);
        goto fail;
    }

#ifdef TCP_FASTOPEN
    if (socket_options->option_tcp_fast_open)
    {
        const int yes = 1;
        setsockopt(sockfd, IPPROTO_TCP, TCP_FASTOPEN, (const char *) &yes, sizeof(yes));
    }
#endif

    if (socket_options->fwmark != kFwMarkInvalid)
    {
        if (socketOptionSetFwMark(sockfd, socket_options->fwmark) < 0)
        {
            error = socketERRNO();
            LOGE("TcpConnector: refusing connection: SO_MARK failed (fd=%d, mark=%d, socket_error=%d)",
                 sockfd,
                 socket_options->fwmark,
                 error);
            goto fail;
        }
    }

    if (! bindSourceIpIfNeeded(sockfd, addr_type, socket_options, &error))
    {
        goto fail;
    }

    // WIO adoption, splice and idle registration are infrastructure
    // failures. They do not establish an opening failure on this route.
    wio_t *io = wioGet(loop, sockfd);
    if (UNLIKELY(io == NULL))
    {
        SAFE_CLOSESOCKET(sockfd);
        closeBeforeAttachment(t, l);
        return;
    }

#if defined(OS_LINUX) && ! defined(OS_ANDROID)
    wioSetPeerWriteShutdownDetection(io, lineIsFallback(l));
#endif

    if (tunnelGetChain(t)->supports_splice && ! linePrefersOrdinaryReadDownstream(l))
    {
        if (UNLIKELY(wioEnableSplice(io) != 0))
        {
            LOGE("TcpConnector: failed to enable splice for FD:%x (errno:%d)", wioGetFD(io), errno);
            goto fail_io;
        }
    }

    local_idle_table_t *table = tcpconnectorTryEnsureLineIdleTable(ts, l);
    if (UNLIKELY(table == NULL))
        goto fail_io;
    if (! tcpAdapterAttach(t, l, io, table, true, kReadWriteTimeoutMs, kReadWriteTimeoutMs))
    {
        LOGE("TcpConnector: failed to register idle item for io id:%u FD:%x", wioGetID(io), wioGetFD(io));
        goto fail_io;
    }

    sockaddr_u addr = addresscontextToSockAddr(dest_ctx);
    wioSetPeerAddr(io, &addr.sa, (int) sockaddrLen(&addr));
    wioSetCallBackConnect(io, tcpconnectorOnOutBoundConnected);
    wioSetConnectTimeout(io, kConnectTimeoutMs);

    discard wioConnect(io);
    return;

fail_io:
    wioClose(io);
    closeBeforeAttachment(t, l);
    return;

fail:
    SAFE_CLOSESOCKET(sockfd);
    if (! tunnelTryRejectOpen(t, l, kLineFailureSetup, error))
        closeBeforeAttachment(t, l);
}

bool tcpconnectorDomainResolverPrepare(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate)
{
    discard resolver;

    const tcpconnector_destination_t   *selected = selectDestination(tunnelGetConstState(connector));
    tcpconnector_prepared_connection_t *prepared = user_lstate;
    address_context_t                  *dest_ctx = lineGetDestinationAddressContext(l);
    const bool                          pinned   = addresscontextDestinationIsPinned(dest_ctx);
    if (pinned && (! addresscontextIsValid(dest_ctx) || ! addresscontextHasPort(dest_ctx)))
    {
        LOGE("TcpConnector: pinned destination requires a valid address and port");
        return false;
    }
    if (addresscontextSelectTransport(dest_ctx, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(connector, dest_ctx, kAddressContextTransportTcp);
        return false;
    }

    // A pin fixes the endpoint and disables CIDR randomization, but still uses the selected socket settings.
    if (pinned)
        addresscontextSetDestinationPinned(dest_ctx, false);
    else
    {
        applyDestination(l, selected);
        if (! addresscontextHasPort(dest_ctx))
        {
            LOGE("TcpConnector: destination port is not initialized");
            return false;
        }
    }

    prepared->outbound_ip_range = pinned ? 0 : selected->outbound_ip_range;
    prepared->socket_options    = selected->socket_options;
    return true;
}

void tcpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    tcpconnector_tstate_t                    *ts = tunnelGetState(t);
    const tcpconnector_prepared_connection_t *prepared =
        domainresolverTunnelGetUserLineState(ts->domain_resolver.instance, l);
    if (UNLIKELY(prepared == NULL))
    {
        LOGF("TcpConnector: prepared connection settings are missing");
        abortProgramNow(1);
    }

    tcpconnectorBeginConnect(t, l, prepared);
}
