#include "DomainResolver/transport.h"
#include "DomainResolver/structure.h"

#include "loggers/dns_logger.h"
#include "tunnel_dispatch.h"
#include "wloop_internal.h"

enum
{
    kDnsTransportMaxSockets      = 128,
    kDnsTransportMaxInputEntries = 128,
    kDnsTransportMaxInputBytes   = 1024 * 1024,
    kDnsTransportMaxInputCharge  = 2 * 1024 * 1024,
    kDnsTransportWorkerBytes     = 8 * 1024 * 1024,
    kDnsTransportWorkerCharge    = 16 * 1024 * 1024,
    kDnsTransportMaxQueryCharge  = 2 * 1024 * 1024,
    kDnsTransportReadHigh        = 64 * 1024,
    kDnsTransportReadLow         = 32 * 1024,
    kDnsTransportTcpWriteChunk   = 16 * 1024,
    kDnsTransportMaxDatagram     = 65535
};

typedef enum dns_transport_log_reason_e
{
    kDnsTransportLogSockets,
    kDnsTransportLogHandles,
    kDnsTransportLogSendDatagram,
    kDnsTransportLogReceiveDatagram,
    kDnsTransportLogInputBytes,
    kDnsTransportLogInputEntries,
    kDnsTransportLogInputCharge,
    kDnsTransportLogWorkerBytes,
    kDnsTransportLogWorkerCharge,
    kDnsTransportLogInputAdmission,
    kDnsTransportLogCount
} dns_transport_log_reason_t;

typedef struct domainresolver_socket_s domainresolver_socket_t;
struct domainresolver_socket_s
{
    domainresolver_transport_t *transport;
    domainresolver_socket_t    *next;
    line_t                     *line; /* Owned normal line, independent of application requests. */
    ares_socket_t               handle;
    sockaddr_u                  peer;
    buffer_queue_t              input;
    tunnel_feedback_wait_t      writable;
    tunnel_feedback_wait_t      read_release;
    int                         family;
    uint8_t                     refs; /* Owner worker only. One handle and at most one DNS line. */
    bool                        tcp;
    bool                        transport_established;
    bool                        write_admitted;
    bool                        send_paused;
    bool                        read_paused;
    bool                        failed;
    bool                        eof;
    bool                        read_interest;
    bool                        write_interest;
    bool                        write_blocked;
};

struct domainresolver_transport_s
{
    tunnel_t                *owner;
    tunnel_t                *creator;
    tunnel_t                *egress;
    wid_t                    wid;
    dns_resolver_t           resolver;
    domainresolver_socket_t *sockets;
    struct list_head         pending_queries;
    size_t                   pending_query_charge;
    buffer_budget_t          input_budget;
    log_rate_limiter_t       limit_logs[kDnsTransportLogCount];
    size_t                   socket_count;
    /* Never reuse a virtual descriptor. A readiness snapshot from before close
     * cannot address a later connection, even in a reentrant c-ares callback. */
    uint32_t next_handle;
    bool     quiesced;
};

static void dnsTransportLogLimit(domainresolver_transport_t *transport, const domainresolver_socket_t *socket, int type,
                                 dns_transport_log_reason_t reason, size_t used, size_t incoming, size_t limit)
{
    assert(currentThreadOwnsWorker(transport->wid));
    static const char *const        names[kDnsTransportLogCount] = {"socket-count",
                                                                    "socket-id",
                                                                    "send-datagram-size",
                                                                    "receive-datagram-size",
                                                                    "input-bytes",
                                                                    "input-entries",
                                                                    "input-buffer-charge",
                                                                    "worker-input-bytes",
                                                                    "worker-input-buffer-charge",
                                                                    "input-queue-admission"};
    const log_rate_limiter_report_t report =
        logRateLimiterRecordImmediate(&transport->limit_logs[reason], kDomainResolverLimitLogIntervalMs);
    if (! report.should_log)
        return;

    char        address[SOCKADDR_STRLEN];
    const char *peer = "unassigned"; /* c-ares supplies the peer only after opening a socket. */
    if (socket != NULL && (socket->peer.sa.sa_family == AF_INET || socket->peer.sa.sa_family == AF_INET6))
        peer = SOCKADDR_STR(&socket->peer, address);
    const bool    opening = reason == kDnsTransportLogSockets || reason == kDnsTransportLogHandles;
    const bool    sending = reason == kDnsTransportLogSendDatagram;
    const char   *action  = opening ? "refusing-dns-socket" : sending ? "rejecting-dns-send" : "closing-dns-transport";
    const node_t *node    = transport->owner->node;
    loggerPrint(getDnsLogger(),
                opening || sending ? LOG_LEVEL_WARN : LOG_LEVEL_ERROR,
                "DomainResolver: node=%s worker=%u peer=%s transport=%s reason=%s "
                "used=%zu incoming=%zu limit=%zu action=%s suppressed=%llu",
                node->name != NULL ? node->name : "<unnamed>",
                (unsigned) transport->wid,
                peer,
                type == SOCK_STREAM  ? "tcp"
                : type == SOCK_DGRAM ? "udp"
                                     : "unknown",
                names[reason],
                used,
                incoming,
                limit,
                action,
                (unsigned long long) (report.events - 1));
}

static void dnsTransportSetError(int error)
{
#ifdef OS_WIN
    int socket_error = WSAEINVAL;
    switch (error)
    {
    case EWOULDBLOCK:
        socket_error = WSAEWOULDBLOCK;
        break;
    case EINPROGRESS:
        socket_error = WSAEINPROGRESS;
        break;
    case ECONNREFUSED:
        socket_error = WSAECONNREFUSED;
        break;
    case ENOSYS:
        socket_error = WSAEOPNOTSUPP;
        break;
    case EBADF:
        socket_error = WSAEBADF;
        break;
    case EAFNOSUPPORT:
        socket_error = WSAEAFNOSUPPORT;
        break;
    case ENOBUFS:
        socket_error = WSAENOBUFS;
        break;
    default:
        break;
    }
    WSASetLastError(socket_error);
#else
    errno = error;
#endif
}

static domainresolver_socket_t *dnsTransportSocket(domainresolver_transport_t *transport, ares_socket_t handle)
{
    for (domainresolver_socket_t *socket = transport->sockets; socket != NULL; socket = socket->next)
        if (socket->handle == handle)
            return socket;
    return NULL;
}

static bool dnsTransportCanWrite(const domainresolver_socket_t *socket)
{
    return (socket->write_interest || socket->write_blocked) && socket->write_admitted && ! socket->send_paused &&
           ! socket->failed && socket->line != NULL && lineCanStartWork(socket->line, socket->transport->creator);
}

static void dnsTransportWritable(void *userdata)
{
    domainresolver_socket_t *socket = userdata;
    socket->write_admitted          = lineTunnelIsAttached(socket->line, socket->transport->egress);
    if (dnsTransportCanWrite(socket))
        asyncdnsWakeTransport(&socket->transport->resolver);
}

/* Leave a short write's suffix with c-ares. One wake handles Init,
 * parked output and the Pause or Finish following the last write. */
static void dnsTransportSettleWrite(domainresolver_socket_t *socket)
{
    if (! tunnelDeliveryPending(socket->line, true))
    {
        socket->write_admitted = lineTunnelIsAttached(socket->line, socket->transport->egress);
        return;
    }
    socket->write_admitted = false;
    const bool waiting     = tunnelDecide(socket->transport->creator,
                                      socket->line,
                                      true,
                                      kTunnelDecisionDelivery,
                                      false,
                                      &socket->writable,
                                      dnsTransportWritable,
                                      socket);
    discard    waiting; // Line retirement or channel shutdown owns the socket on refusal.
}

static void dnsTransportUnrefSocket(domainresolver_socket_t *socket)
{
    assert(socket->refs != 0);
    if (--socket->refs == 0)
        memoryFree(socket);
}

static domainresolver_socket_t *dnsTransportLine(tunnel_t *owner, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    domainresolver_lstate_t *ls = lineGetState(line, owner);
    assert(ls->dns_transport != NULL);
    return ls->dns_transport;
}

static bool dnsTransportPeerEquals(const sockaddr_u *peer, const struct sockaddr *address, ares_socklen_t length)
{
    if (address == NULL || address->sa_family != peer->sa.sa_family)
        return false;
    if (address->sa_family == AF_INET && length >= (ares_socklen_t) sizeof(struct sockaddr_in))
    {
        const struct sockaddr_in *other = (const struct sockaddr_in *) address;
        return peer->sin.sin_port == other->sin_port && peer->sin.sin_addr.s_addr == other->sin_addr.s_addr;
    }
    if (address->sa_family == AF_INET6 && length >= (ares_socklen_t) sizeof(struct sockaddr_in6))
    {
        const struct sockaddr_in6 *other = (const struct sockaddr_in6 *) address;
        return peer->sin6.sin6_port == other->sin6_port && peer->sin6.sin6_scope_id == other->sin6_scope_id &&
               memcmp(&peer->sin6.sin6_addr, &other->sin6_addr, sizeof(other->sin6_addr)) == 0;
    }
    return false;
}

/* The shared entry and preparation hook are fixed before the first lookup.
 * A private DNS head has no application preparation storage of its own. */
static bool dnsTransportUsesPreparation(const domainresolver_tstate_t *ts)
{
    return ts->shared_entry != NULL && ts->dns_egress == ts->shared_entry && ts->prepare != NULL;
}

static void dnsTransportReleaseLine(tunnel_t *owner, line_t *line)
{
    domainresolver_lstate_t *ls     = lineGetState(line, owner);
    domainresolver_tstate_t *ts     = tunnelGetState(owner);
    domainresolver_socket_t *socket = ls->dns_transport;
    ls->dns_transport               = NULL;
    if (dnsTransportUsesPreparation(ts) && ts->user_lstate_size > 0)
    {
        void *storage = domainresolverGetUserLineState(ts, ls);
        if (ts->user_lstate_destroy != NULL)
            ts->user_lstate_destroy(owner, ts->prepare_owner, line, storage);
        memoryZeroAligned32(storage, ts->user_lstate_size);
    }
    dnsTransportUnrefSocket(socket);
}

static void dnsTransportDetachLine(domainresolver_socket_t *socket, bool failed)
{
    line_t *line = socket->line;
    if (line == NULL)
        return;
    tunnel_t *creator = socket->transport->creator;
    tunnelCancelFeedback(&socket->writable);
    tunnelCancelFeedback(&socket->read_release);
    socket->line = NULL;
    if (failed && socket->tcp)
        tunnelFailLine(creator, line);
    else
        tunnelCloseFrom(creator, line);
}

static void dnsTransportFail(domainresolver_socket_t *socket)
{
    domainresolver_transport_t *transport = socket->transport;
    socket->failed                        = true;
    dnsTransportDetachLine(socket, true);
    asyncdnsWakeTransport(&transport->resolver);
}

static ares_socket_t dnsTransportOpen(int family, int type, int protocol, void *userdata)
{
    discard                     protocol;
    domainresolver_transport_t *transport = userdata;
    assert(currentThreadOwnsWorker(transport->wid));
    if (transport->quiesced)
    {
        dnsTransportSetError(ENOBUFS);
        return ARES_SOCKET_BAD;
    }
    if (transport->socket_count >= kDnsTransportMaxSockets || transport->next_handle == INT_MAX)
    {
        if (transport->socket_count >= kDnsTransportMaxSockets)
            dnsTransportLogLimit(
                transport, NULL, type, kDnsTransportLogSockets, transport->socket_count, 1, kDnsTransportMaxSockets);
        else
            dnsTransportLogLimit(transport, NULL, type, kDnsTransportLogHandles, transport->next_handle, 1, INT_MAX);
        dnsTransportSetError(ENOBUFS);
        return ARES_SOCKET_BAD;
    }
    if ((family != AF_INET && family != AF_INET6) || (type != SOCK_STREAM && type != SOCK_DGRAM))
    {
        dnsTransportSetError(EAFNOSUPPORT);
        return ARES_SOCKET_BAD;
    }
    domainresolver_socket_t *socket = memoryAllocate(sizeof(*socket));
    *socket                         = (domainresolver_socket_t) {
                                .transport = transport,
                                .next      = transport->sockets,
                                .refs      = 1,
                                .handle    = (ares_socket_t) ++transport->next_handle,
                                .family    = family,
                                .tcp       = type == SOCK_STREAM,
    };
    bufferqueueInitEmpty(&socket->input);
    bufferqueueAttachBudget(&socket->input, &transport->input_budget);
    transport->sockets = socket;
    ++transport->socket_count;
    return socket->handle;
}

static int dnsTransportClose(ares_socket_t handle, void *userdata)
{
    domainresolver_transport_t *transport = userdata;
    domainresolver_socket_t   **link      = &transport->sockets;
    while (*link != NULL && (*link)->handle != handle)
        link = &(*link)->next;
    domainresolver_socket_t *socket = *link;
    if (socket == NULL)
    {
        dnsTransportSetError(EBADF);
        return -1;
    }
    *link = socket->next;
    --transport->socket_count;
    socket->failed = true;
    dnsTransportDetachLine(socket, false);
    bufferqueueDestroy(&socket->input);
    /* Earlier inbound events can still reach this line before local close.
     * A detached record lets them see socket->line == NULL safely. */
    dnsTransportUnrefSocket(socket);
    return 0;
}

static int dnsTransportSetOption(ares_socket_t handle, ares_socket_opt_t option, const void *value,
                                 ares_socklen_t length, void *userdata)
{
    discard handle;
    discard option;
    discard value;
    discard length;
    discard userdata;
    /* These virtual sockets have no kernel socket options, including TCP Fast Open. */
    dnsTransportSetError(ENOSYS);
    return -1;
}

static int dnsTransportConnect(ares_socket_t handle, const struct sockaddr *address, ares_socklen_t length,
                               unsigned int flags, void *userdata)
{
    domainresolver_transport_t *transport = userdata;
    domainresolver_socket_t    *socket    = dnsTransportSocket(transport, handle);
    if (socket == NULL || socket->failed || socket->line != NULL || flags != 0 || address == NULL ||
        address->sa_family != socket->family ||
        (socket->family == AF_INET && length != (ares_socklen_t) sizeof(struct sockaddr_in)) ||
        (socket->family == AF_INET6 && length != (ares_socklen_t) sizeof(struct sockaddr_in6)))
    {
        dnsTransportSetError(ECONNREFUSED);
        return -1;
    }
    memoryCopy(&socket->peer, address, (size_t) length);
    /* c-ares chooses this address solely from the resolver's explicit numeric
     * server list. This line is a connected logical flow: terminal UDP adapters
     * demultiplex by the full peer (including port), while proxy protocols bind
     * their reply stream to this target. A local source context is not recvfrom
     * metadata and must never be used to authenticate the DNS peer. */
    line_t *line = lineCreateForTunnel(transport->creator, transport->wid);
    socket->line = line;
    ++socket->refs;
    domainresolver_lstate_t *ls = lineGetState(line, transport->owner);
    ls->dns_transport           = socket;
    addresscontextFromSockAddrWithProtocol(
        lineGetDestinationAddressContext(line), &socket->peer, socket->tcp ? IP_PROTO_TCP : IP_PROTO_UDP);
    addresscontextSetResolverDns(lineGetDestinationAddressContext(line), true);
    /* The first logical endpoint consumer must use this exact DNS target. A
     * proxy consumes the one-shot pin before its outer connector selects the
     * independently configured VPN peer. */
    addresscontextSetDestinationPinned(lineGetDestinationAddressContext(line), true);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), socket->tcp ? IP_PROTO_TCP : IP_PROTO_UDP);
    linePreferOrdinaryReadBoth(line);
    lineRef(line);
    domainresolver_tstate_t *ts = tunnelGetState(transport->owner);
    if (dnsTransportUsesPreparation(ts))
    {
        /* This owned line already contains the exact transport association.
         * Ordinary helper Init would overwrite it. Only initialize the owner's
         * preparation storage and run its destination selector once. */
        if (ts->user_lstate_size > 0)
            memoryZeroAligned32(domainresolverGetUserLineState(ts, ls), ts->user_lstate_size);
        const bool prepared =
            ts->prepare(transport->owner, ts->prepare_owner, line, domainresolverGetUserLineState(ts, ls));
        if (! lineCanStartWork(line, transport->creator))
            goto failed;
        if (! prepared)
        {
            dnsTransportFail(socket);
            goto failed;
        }
    }
    /* The egress can close the DNS line before this outer Init returns. */
    tunnelSelectUpstreamInit(transport->creator, line, transport->egress);
    if (! lineCanStartWork(line, transport->creator))
        goto failed;
    lineUnref(line);
    dnsTransportSettleWrite(socket);
    if (socket->tcp && ! socket->transport_established)
    {
        dnsTransportSetError(EINPROGRESS);
        return -1;
    }
    return 0;
failed:
    lineUnref(line);
    dnsTransportSetError(ECONNREFUSED);
    return -1;
}

static ares_ssize_t dnsTransportSend(ares_socket_t handle, const void *data, size_t length, int flags,
                                     const struct sockaddr *address, ares_socklen_t address_length, void *userdata)
{
    discard                     flags;
    domainresolver_transport_t *transport = userdata;
    domainresolver_socket_t    *socket    = dnsTransportSocket(transport, handle);
    if (socket == NULL || socket->line == NULL || ! tunnelDispatchAdmitCallback(socket->line, transport->creator) ||
        (address != NULL && ! dnsTransportPeerEquals(&socket->peer, address, address_length)))
    {
        dnsTransportSetError(ECONNREFUSED);
        return -1;
    }
    if (! socket->write_admitted || socket->send_paused)
    {
        /* c-ares 1.34.8 clears UDP WRITE interest after a would-block flush.
         * Retain that pending send independently until capacity can retry it. */
        socket->write_blocked = true;
        dnsTransportSetError(EWOULDBLOCK);
        return -1;
    }
    socket->write_blocked = false;
    if (! socket->tcp && length > kDnsTransportMaxDatagram)
    {
        dnsTransportLogLimit(
            transport, socket, SOCK_DGRAM, kDnsTransportLogSendDatagram, 0, length, kDnsTransportMaxDatagram);
        dnsTransportSetError(ENOBUFS);
        return -1;
    }
    const size_t accepted = socket->tcp ? min(length, (size_t) kDnsTransportTcpWriteChunk) : length;
    line_t      *line     = socket->line;
    sbuf_t      *buf =
        bufferpoolGetBestFit(lineGetBufferPool(line), accepted, tunnelGetChain(transport->owner)->sum_padding_left);
    sbufSetLength(buf, accepted);
    sbufWrite(buf, data, accepted);
    /* c-ares owns its write memory. Only this copied, pool-owned buffer crosses
     * the tunnel boundary; a TCP short write leaves its suffix with c-ares. */
    tunnelUpstreamPayload(transport->egress, line, buf);
    if (socket->line != NULL)
        dnsTransportSettleWrite(socket);
    return (ares_ssize_t) accepted;
}

static void dnsTransportResumeReader(void *userdata)
{
    domainresolver_socket_t *socket  = userdata;
    tunnel_t                *creator = socket->transport->creator;
    if (tunnelInputBlocked(creator, socket->line, false))
        return; // Replay reached the high watermark again under the same Pause.
    socket->read_paused = false;
    tunnelNextUpstreamResume(creator, socket->line);
}

static ares_ssize_t dnsTransportReceive(ares_socket_t handle, void *data, size_t length, int flags,
                                        struct sockaddr *address, ares_socklen_t *address_length, void *userdata)
{
    discard                     flags;
    domainresolver_transport_t *transport = userdata;
    domainresolver_socket_t    *socket    = dnsTransportSocket(transport, handle);
    if (socket == NULL)
    {
        dnsTransportSetError(EBADF);
        return -1;
    }
    sbuf_t *buf = bufferqueuePopFront(&socket->input);
    if (buf == NULL)
    {
        if (socket->failed)
        {
            if (socket->eof)
                return 0;
            dnsTransportSetError(ECONNREFUSED);
            return -1;
        }
        dnsTransportSetError(EWOULDBLOCK);
        return -1;
    }
    size_t copied = min(length, sbufGetLength(buf));
    memoryCopy(data, sbufGetRawPtr(buf), copied);
    if (address != NULL && address_length != NULL)
    {
        const ares_socklen_t peer_length = (ares_socklen_t) sockaddrLen(&socket->peer);
        memoryCopy(address, &socket->peer, min((size_t) *address_length, (size_t) peer_length));
        *address_length = peer_length;
    }
    if (socket->tcp && copied < sbufGetLength(buf))
    {
        sbufShiftRight(buf, copied);
        /* The exact entry was just removed; its smaller replacement cannot
         * exceed the unchanged worker budget or require a new queue slot. */
        bufferqueuePushFront(&socket->input, buf);
    }
    else
        bufferpoolReuseBuffer(getWorkerBufferPool(transport->wid), buf);

    // Queued bytes belong to the virtual socket even after line cleanup.
    // Reopening the line's receive gate is a separate owner operation.
    if (socket->read_paused && socket->line != NULL && bufferqueueGetLength(&socket->input) <= kDnsTransportReadLow &&
        tunnelDispatchAdmitCallback(socket->line, transport->creator))
    {
        // A direct receive outside a channel callback can service the gate
        // on exit. Register the drain check in the same operation.
        wloopEnterOperation();
        tunnelUnblockDownstreamPayload(transport->creator, socket->line);
        if (! tunnelDecide(transport->creator,
                           socket->line,
                           false,
                           kTunnelDecisionInputDrained,
                           false,
                           &socket->read_release,
                           dnsTransportResumeReader,
                           socket))
            tunnelFailLine(transport->creator, socket->line);
        wloopLeaveOperation(transport->resolver.loop);
    }
    return (ares_ssize_t) copied;
}

static void dnsTransportState(void *userdata, ares_socket_t handle, int readable, int writable)
{
    domainresolver_transport_t *transport = userdata;
    domainresolver_socket_t    *socket    = dnsTransportSocket(transport, handle);
    if (socket == NULL)
        return;
    socket->read_interest  = readable != 0;
    socket->write_interest = writable != 0;
    if ((readable && (socket->failed || bufferqueueGetEntryCount(&socket->input) != 0)) || dnsTransportCanWrite(socket))
        asyncdnsWakeTransport(&transport->resolver);
}

static void dnsTransportProcess(void *userdata)
{
    domainresolver_transport_t *transport = userdata;
    ares_fd_events_t            events[kDnsTransportMaxSockets];
    size_t                      count = 0;
    /* Snapshot before processing: c-ares may close sockets and tunnel callbacks
     * may queue new input. Closed handles are never reused, so stale entries
     * remain harmless. Synchronous callbacks only arrange another timer tick. */
    for (domainresolver_socket_t *socket = transport->sockets; socket != NULL; socket = socket->next)
    {
        unsigned int ready = ARES_FD_EVENT_NONE;
        if (socket->read_interest && (socket->failed || bufferqueueGetEntryCount(&socket->input) != 0))
            ready |= ARES_FD_EVENT_READ;
        if (dnsTransportCanWrite(socket))
        {
            ready |= ARES_FD_EVENT_WRITE;
            /* Consume the independent retry once. A send that blocks again
             * republishes it; an empty c-ares output queue cannot spin it. */
            socket->write_blocked = false;
        }
        if (ready != ARES_FD_EVENT_NONE)
            events[count++] = (ares_fd_events_t) {.fd = socket->handle, .events = ready};
    }
    discard ares_process_fds(transport->resolver.channel, events, count, ARES_PROCESS_FLAG_NONE);
    /* Interest callbacks are edge notifications in the pinned c-ares release.
     * A short TCP write can leave WRITE unchanged; rearm the level while actual
     * capacity remains rather than waiting for the query deadline. */
    for (domainresolver_socket_t *socket = transport->sockets; socket != NULL; socket = socket->next)
    {
        if ((socket->read_interest && (socket->failed || bufferqueueGetEntryCount(&socket->input) != 0)) ||
            dnsTransportCanWrite(socket))
        {
            asyncdnsWakeTransport(&transport->resolver);
            break;
        }
    }
}

domainresolver_transport_t *domainresolverTransportCreate(tunnel_t *owner, tunnel_t *egress, wid_t wid,
                                                          const asyncdns_options_t *options)
{
    assert(owner != NULL && egress != NULL && currentThreadOwnsWorker(wid));
    assert(options != NULL && options->servers_csv != NULL);
    domainresolver_transport_t    *transport = memoryAllocate(sizeof(*transport));
    const domainresolver_tstate_t *ts        = tunnelGetState(owner);
    *transport                               = (domainresolver_transport_t) {
                                      .owner   = owner,
                                      .creator = ts->dns_head != NULL ? ts->dns_head : owner,
                                      .egress  = egress,
                                      .wid     = wid,
    };
    list_init(&transport->pending_queries);
    bufferbudgetInit(&transport->input_budget,
                     (buffer_budget_cost_t) {kDnsTransportWorkerBytes, kDnsTransportWorkerCharge});
    const struct ares_socket_functions_ex functions = {
        .version     = 1,
        .flags       = ARES_SOCKFUNC_FLAG_NONBLOCKING,
        .asocket     = dnsTransportOpen,
        .aclose      = dnsTransportClose,
        .asetsockopt = dnsTransportSetOption,
        .aconnect    = dnsTransportConnect,
        .arecvfrom   = dnsTransportReceive,
        .asendto     = dnsTransportSend,
        /* No invented VPN-exit source address, native bind or interface APIs. */
    };
    int status = asyncdnsInitCustom(&transport->resolver,
                                    getWorkerLoop(wid),
                                    options,
                                    &functions,
                                    dnsTransportState,
                                    dnsTransportProcess,
                                    transport);
    if (status != ARES_SUCCESS)
    {
        memoryFree(transport);
        return NULL;
    }
    return transport;
}

typedef struct dns_pending_query_s
{
    struct list_head            entry;
    wloop_deferred_t            wake;
    domainresolver_transport_t *transport;
    line_t                     *line;
    domainresolver_query_t      query;
    size_t                      charge;
    char                        names[];
} dns_pending_query_t;

static int dnsTransportSubmitQuery(domainresolver_transport_t *transport, line_t *line,
                                   const domainresolver_query_t *query)
{
    if (query->raw != NULL)
        return asyncdnsResolveFamily(&transport->resolver,
                                     query->domain,
                                     query->service,
                                     query->socktype,
                                     query->family,
                                     query->raw,
                                     query->userdata);
    return lineResolveDomainOnResolverFamilyAsync(line,
                                                  &transport->resolver,
                                                  query->domain,
                                                  query->service,
                                                  query->socktype,
                                                  query->family,
                                                  query->on_line,
                                                  query->tunnel,
                                                  query->userdata);
}

static void dnsTransportUnlinkQuery(dns_pending_query_t *pending)
{
    list_del(&pending->entry);
    pending->transport->pending_query_charge -= pending->charge;
}

static void dnsTransportRunQuery(void *userdata)
{
    dns_pending_query_t          *pending   = userdata;
    domainresolver_transport_t   *transport = pending->transport;
    const domainresolver_query_t *query     = &pending->query;
    /* A cache hit can complete synchronously. A successful submission
     * transfers completion to c-ares, including its shutdown path. */
    dnsTransportUnlinkQuery(pending);
    int status = transport->quiesced ? ARES_ECANCELLED : dnsTransportSubmitQuery(transport, pending->line, query);
    if (status != ARES_SUCCESS)
    {
        if (query->raw != NULL)
            query->raw(query->userdata, status, ares_strerror(status), NULL, 0);
        else if (! asyncdnsStatusIsShutdown(status) && tunnelDispatchAdmitCallback(pending->line, query->tunnel))
            query->on_line(query->tunnel, pending->line, query->userdata, status, ares_strerror(status), NULL, 0);
    }
    if (pending->line != NULL)
        lineUnref(pending->line);
    memoryFree(pending);
}

int domainresolverTransportResolve(domainresolver_transport_t *transport, line_t *line,
                                   const domainresolver_query_t *query)
{
    assert(currentThreadOwnsWorker(transport->wid) && lineGetWID(line) == transport->wid);
    assert(query->raw == NULL || query->on_line == NULL);
    if (query->domain == NULL || query->domain[0] == '\0' || (query->raw == NULL && query->on_line == NULL))
        return ARES_EFORMERR;
    if (transport->quiesced)
        return ARES_ECANCELLED;
    /* Immediate line-bound submission checks admission in the line API.
     * Only the deferred path acquires its own line reference here. */
    if (tunnelDispatchCanStartBatch(line))
        return dnsTransportSubmitQuery(transport, line, query);
    if (query->on_line != NULL && ! tunnelDispatchAdmitCallback(line, query->tunnel))
        return ARES_ECANCELLED;

    /* A virtual socket can open and immediately close its own DNS line.
     * Enter c-ares outside the submitting tunnel's traversal so the new
     * line's Init can run before the socket closes. */
    const size_t available    = kDnsTransportMaxQueryCharge - transport->pending_query_charge;
    const size_t domain_size  = stringLength(query->domain) + 1;
    const size_t service_size = query->service == NULL ? 0 : stringLength(query->service) + 1;
    if (available < sizeof(dns_pending_query_t) || domain_size > available - sizeof(dns_pending_query_t) ||
        service_size > available - sizeof(dns_pending_query_t) - domain_size)
        return ARES_EREFUSED;

    const size_t         charge  = sizeof(dns_pending_query_t) + domain_size + service_size;
    dns_pending_query_t *pending = memoryAllocate(charge);
    *pending                     = (dns_pending_query_t) {
                            .transport = transport, .line = query->on_line != NULL ? line : NULL, .query = *query, .charge = charge};
    memoryCopy(pending->names, query->domain, domain_size);
    pending->query.domain = pending->names;
    if (service_size != 0)
    {
        memoryCopy(pending->names + domain_size, query->service, service_size);
        pending->query.service = pending->names + domain_size;
    }
    list_add_tail(&pending->entry, &transport->pending_queries);
    transport->pending_query_charge += charge;
    if (! wloopDefer(transport->resolver.loop, &pending->wake, dnsTransportRunQuery, pending))
    {
        dnsTransportUnlinkQuery(pending);
        memoryFree(pending);
        return ARES_ECANCELLED;
    }
    if (pending->line != NULL)
        lineRef(pending->line);
    return ARES_SUCCESS;
}

void domainresolverTransportQuiesce(domainresolver_transport_t *transport)
{
    assert(currentThreadOwnsWorker(transport->wid));
    if (transport->quiesced)
        return;
    transport->quiesced = true;
    while (! list_empty(&transport->pending_queries))
    {
        dns_pending_query_t *pending = list_first_entry(&transport->pending_queries, dns_pending_query_t, entry);
        discard              wloopDeferCancel(transport->resolver.loop, &pending->wake);
        dnsTransportRunQuery(pending);
    }
    assert(transport->pending_query_charge == 0);
    /* Suppress application completion while c-ares settles every retained query
     * reference. Socket close drains owned lines while neighbours/pools live. */
    asyncdnsCleanup(&transport->resolver);
    assert(transport->sockets == NULL && transport->socket_count == 0);
    bufferbudgetAssertEmpty(&transport->input_budget);
}

void domainresolverTransportDestroy(domainresolver_transport_t *transport)
{
    if (transport == NULL)
        return;
    domainresolverTransportQuiesce(transport);
    memoryFree(transport);
}

void domainresolverTransportEst(tunnel_t *owner, line_t *line)
{
    domainresolver_socket_t *socket = dnsTransportLine(owner, line);
    if (socket->line != line)
        return;
    socket->transport_established = true;
}

void domainresolverTransportCleanup(tunnel_t *owner, line_t *line, line_cleanup_reason_t reason)
{
    domainresolver_socket_t *socket = dnsTransportLine(owner, line);
    // A local c-ares close may already have detached the handle and
    // destroyed the input queue. The creator still owns its line reference.
    if (socket->line != NULL)
    {
        assert(socket->line == line);
        socket->line = NULL;
        tunnelCancelFeedback(&socket->writable);
        tunnelCancelFeedback(&socket->read_release);
        socket->eof    = reason == kLineCleanupNormal && socket->tcp && socket->transport_established;
        socket->failed = true;
        asyncdnsWakeTransport(&socket->transport->resolver);
    }
    dnsTransportReleaseLine(owner, line);
}

void domainresolverTransportPayload(tunnel_t *owner, line_t *line, sbuf_t *buf)
{
    domainresolver_socket_t *socket = dnsTransportLine(owner, line);
    if (socket->line != line)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    size_t length = sbufGetLength(buf);
    if (socket->tcp && length == 0)
    {
        /* Empty stream payload is not EOF. Only Finish may close this stream. */
        lineReuseBuffer(line, buf);
        return;
    }
    if ((! socket->tcp && length > kDnsTransportMaxDatagram) ||
        length > kDnsTransportMaxInputBytes - bufferqueueGetLength(&socket->input) ||
        bufferqueueGetEntryCount(&socket->input) >= kDnsTransportMaxInputEntries)
    {
        const int type = socket->tcp ? SOCK_STREAM : SOCK_DGRAM;
        if (! socket->tcp && length > kDnsTransportMaxDatagram)
            dnsTransportLogLimit(
                socket->transport, socket, type, kDnsTransportLogReceiveDatagram, 0, length, kDnsTransportMaxDatagram);
        else if (length > kDnsTransportMaxInputBytes - bufferqueueGetLength(&socket->input))
            dnsTransportLogLimit(socket->transport,
                                 socket,
                                 type,
                                 kDnsTransportLogInputBytes,
                                 bufferqueueGetLength(&socket->input),
                                 length,
                                 kDnsTransportMaxInputBytes);
        else
            dnsTransportLogLimit(socket->transport,
                                 socket,
                                 type,
                                 kDnsTransportLogInputEntries,
                                 bufferqueueGetEntryCount(&socket->input),
                                 1,
                                 kDnsTransportMaxInputEntries);
        lineReuseBuffer(line, buf);
        dnsTransportFail(socket);
        return;
    }
    buf           = sbufEnsureOrdinary(lineGetBufferPool(line), buf);
    size_t charge = sbufGetQueueCharge(buf);
    if (charge > kDnsTransportMaxInputCharge - bufferqueueGetCharge(&socket->input) ||
        ! bufferqueueTryPushBack(&socket->input, &buf))
    {
        const int                  type = socket->tcp ? SOCK_STREAM : SOCK_DGRAM;
        const buffer_budget_cost_t used = bufferbudgetGetUsage(&socket->transport->input_budget);
        if (charge > kDnsTransportMaxInputCharge - bufferqueueGetCharge(&socket->input))
            dnsTransportLogLimit(socket->transport,
                                 socket,
                                 type,
                                 kDnsTransportLogInputCharge,
                                 bufferqueueGetCharge(&socket->input),
                                 charge,
                                 kDnsTransportMaxInputCharge);
        else if (length > kDnsTransportWorkerBytes - used.bytes)
            dnsTransportLogLimit(socket->transport,
                                 socket,
                                 type,
                                 kDnsTransportLogWorkerBytes,
                                 used.bytes,
                                 length,
                                 kDnsTransportWorkerBytes);
        else if (charge > kDnsTransportWorkerCharge - used.charge)
            dnsTransportLogLimit(socket->transport,
                                 socket,
                                 type,
                                 kDnsTransportLogWorkerCharge,
                                 used.charge,
                                 charge,
                                 kDnsTransportWorkerCharge);
        else
            dnsTransportLogLimit(socket->transport,
                                 socket,
                                 type,
                                 kDnsTransportLogInputAdmission,
                                 used.bytes,
                                 length,
                                 kDnsTransportWorkerBytes);
        lineReuseBuffer(line, buf);
        dnsTransportFail(socket);
        return;
    }
    asyncdnsWakeTransport(&socket->transport->resolver);
    if (bufferqueueGetLength(&socket->input) >= kDnsTransportReadHigh)
    {
        tunnel_t *creator = socket->transport->creator;
        tunnelBlockDownstreamPayload(creator, line);
        if (! socket->read_paused)
        {
            socket->read_paused = true;
            tunnelNextUpstreamPause(creator, line);
        }
    }
}

void domainresolverTransportPause(tunnel_t *owner, line_t *line)
{
    domainresolver_socket_t *socket = dnsTransportLine(owner, line);
    if (socket->line == line)
        socket->send_paused = true;
}

void domainresolverTransportResume(tunnel_t *owner, line_t *line)
{
    domainresolver_socket_t *socket = dnsTransportLine(owner, line);
    if (socket->line == line)
    {
        socket->send_paused = false;
        asyncdnsWakeTransport(&socket->transport->resolver);
    }
}
