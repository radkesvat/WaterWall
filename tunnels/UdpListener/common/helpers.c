#include "structure.h"

#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"

void udplistenerOnConnectionExpire(local_idle_item_t *idle_udp)
{
    udplistener_lstate_t *ls = idle_udp->userdata;
    assert(ls != NULL && ls->tunnel != NULL);
    idle_udp->userdata = NULL;
    ls->idle_handle    = NULL;
    /* A natural expiry still owns its lookup key. Worker drain already removed it. */
    if (idle_udp->table != NULL && ! localidletableRemoveIdleItem(idle_udp->table, idle_udp))
    {
        LOGF("UdpListener: failed to detach an expired peer from its idle inventory");
        abortProgramNow(1);
    }

    LOGD("UdpListener: expired 1 udp connection FD:%x ", ls->listener_fd);
    if (ls->line->close_deadline_ms != 0 || linePayloadParked(ls->line, true) || linePayloadParked(ls->line, false))
        tunnelFailLine(ls->tunnel, ls->line);
    else
        tunnelCloseFrom(ls->tunnel, ls->line);
}

static bool udpEndpointEquals(const sockaddr_u *left, const sockaddr_u *right)
{
    if (! sockaddrCmpIP(left, right))
    {
        return false;
    }

    sockaddr_u left_copy  = *left;
    sockaddr_u right_copy = *right;
    return sockaddrPort(&left_copy) == sockaddrPort(&right_copy);
}

static bool idleLineMatchesPacket(const udplistener_lstate_t *ls, const udp_payload_t *data)
{
    return ls != NULL && ls->tunnel == data->tunnel && udpEndpointEquals(&ls->peer_addr, &data->peer_addr) &&
           udpEndpointEquals(&ls->local_addr, &data->real_localaddr) &&
           (data->reply_source.sa.sa_family == AF_UNSPEC ? ls->reply_source.sa.sa_family == AF_UNSPEC
                                                         : sockaddrCmpIP(&ls->reply_source, &data->reply_source));
}

// payload that comes here has passed filtering (whitelist, etc that we gave socketmanager) and is ready to be processed
static udplistener_lstate_t *resolvePeer(udp_payload_t *data, bool *created)
{
    udpsock_t          *sock  = data->sock;
    tunnel_t           *t     = data->tunnel;
    wid_t               wid   = data->wid;
    local_idle_table_t *table = udpsockGetWorkerIdleTable(sock);

    if (UNLIKELY(table == NULL))
    {
        return NULL;
    }

    // Key idle lines by (peer addr+port, local addr+port, selected tunnel). A single physical UDP socket can
    // serve more than one logical local endpoint (iptables multiport) AND more than one tunnel: exact endpoint
    // sharing and UDP balance groups let dispatch pick a different filter/tunnel for the same peer over time
    // (e.g. a 60s balance entry expiring while this 300s line is still alive). Peer+local alone could then hand
    // a line created for tunnel A to a packet routed to tunnel B, forwarding B's callbacks over A's line.
    // Including the selected tunnel identity keeps each tunnel's line distinct. For an ordinary single-endpoint,
    // single-tunnel socket the local/tunnel components are constant, so this reduces to peer keying.
    hash_t peeraddr_hash  = sockaddrCalcHashWithPort(&data->peer_addr);
    hash_t localaddr_hash = sockaddrCalcHashWithPort(&data->real_localaddr);
    hash_t tunnel_hash    = (hash_t) (uintptr_t) t;
    hash_t idle_key       = peeraddr_hash;
    idle_key ^= localaddr_hash + 0x9E3779B97F4A7C15ULL + (idle_key << 6) + (idle_key >> 2);
    idle_key ^= tunnel_hash + 0x9E3779B97F4A7C15ULL + (idle_key << 6) + (idle_key >> 2);
    // A group destination can receive packets for the same peer on different local return paths.
    if (data->reply_source.sa.sa_family != AF_UNSPEC && ! sockaddrCmpIP(&data->reply_source, &data->real_localaddr))
        idle_key ^=
            sockaddrCalcHashWithPort(&data->reply_source) + 0x9E3779B97F4A7C15ULL + (idle_key << 6) + (idle_key >> 2);

    local_idle_item_t *idle = localidletableGetIdleItemByHash(table, idle_key);
    // A hash hit must match the full identity; otherwise this is a collision and must fail closed.
    if (idle != NULL)
    {
        udplistener_lstate_t *existing = idle->userdata;
        if (! idleLineMatchesPacket(existing, data))
        {
            LOGW("UdpListener: dropping datagram: peer idle-key collision (worker=%u, packet_bytes=%zu)",
                 (unsigned) wid,
                 sbufGetLength(data->buf));
            return NULL;
        }
        return existing;
    }

    idle = localidletableCreateItem(table, idle_key, NULL, udplistenerOnConnectionExpire, kUdpInitExpireTime);
    if (idle == NULL)
    {
        LOGW("UdpListener: dropping datagram: peer idle registration refused "
             "(worker=%u, packet_bytes=%zu)",
             (unsigned) wid,
             sbufGetLength(data->buf));
        return NULL;
    }
    line_t               *l  = lineCreateForTunnel(t, wid);
    udplistener_lstate_t *ls = lineGetState(l, t);
    udplistenerLinestateInitialize(ls, l, t, sock, &data->peer_addr, &data->real_localaddr, &data->reply_source);
    idle->userdata  = ls;
    ls->idle_handle = idle;

    *created = true;
    return ls;
}

static bool peerActive(const udplistener_lstate_t *ls)
{
    if (ls->source_kind == kUdpListenerSourceStatic)
        return ! udpsockIsRetired(ls->uio);
    const udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(ls->tunnel, ls->dynamic_handle);
    return ep && ep->state == kDynamicEndpointActive && ep->line == ls->line;
}

void udplistenerProgress(tunnel_t *t, line_t *line)
{
    if (tunnelNotified(t, line, false, kNotifyTurn))
    {
        tunnelCloseFrom(t, line);
        return;
    }
    udplistener_lstate_t *ls = lineGetState(line, t);
    if (peerActive(ls))
        udpIngressDeliver(&ls->ingress, line, t, tunnelNextUpstreamPayload);
    else
        udpIngressDrop(&ls->ingress, line, t);
}

typedef struct
{
    udplistener_lstate_t *peer;
    sbuf_t               *buf;
    bool                  created;
} listener_input_t;

static void receiveDatagram(void *context)
{
    const listener_input_t *input = context;
    udplistener_lstate_t   *ls    = input->peer;
    tunnel_t               *t     = ls->tunnel;
    line_t                 *line  = ls->line;
    if (input->created)
        tunnelNextUpstreamInit(t, line);
    // Init can seal the edge, retire the socket or withdraw the dynamic endpoint.
    if (! tunnelCanSend(t, line, true) || (input->created && ! peerActive(ls)))
    {
        lineReuseBuffer(line, input->buf);
        return;
    }
    udpIngressReceive(
        &ls->ingress, line, t, true, input->buf, ls->idle_handle, kUdpKeepExpireTime, tunnelNextUpstreamPayload);
}

void udplistenerReceive(udplistener_lstate_t *ls, sbuf_t *buf, bool created)
{
    listener_input_t input = {.peer = ls, .buf = buf, .created = created};
    buffer_pool_t   *pool  = lineGetBufferPool(ls->line);
    if (! tunnelRunRoot(ls->tunnel, ls->line, receiveDatagram, &input))
        bufferpoolReuseBuffer(pool, buf);
}

void onUdpListenerFilteredPayloadReceived(wevent_t *ev)
{
    udp_payload_t *data = weventGetUserdata(ev);
    assert(currentThreadOwnsWorker(data->wid));
    udplistener_lstate_t *ls = NULL;
    bool                  created = false;
    if (! udpsockIsRetired(data->sock) && ! wloopIsQuiescing(weventGetLoop(ev)))
        ls = resolvePeer(data, &created);

    if (ls == NULL)
        bufferpoolReuseBuffer(getWorkerBufferPool(data->wid), data->buf);
    else
        udplistenerReceive(ls, data->buf, created);
    udppayloadDestroy(data);
}
