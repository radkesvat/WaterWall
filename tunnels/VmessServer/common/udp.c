#include "internal.h"
#include "tunnel_dispatch.h"
#include "tunnel_pressure.h"

bool vmessserverUdpMember(tunnel_t *t, const vmessserver_lstate_t *client, line_t *remote)
{
    if (! client->packetaddr)
        return client->udp_remote_line == remote;
    const vmessserver_lstate_t *backend = lineGetState(remote, t);
    const vmessserver_tstate_t *ts      = tunnelGetState(t);
    return client->udp_destinations != NULL && backend->udp_slot < ts->packetaddr_max_destinations &&
           client->udp_destinations[backend->udp_slot] == remote;
}

void vmessserverUpdateUdpSourcePause(tunnel_t *t, line_t *client_l)
{
    vmessserver_lstate_t *client = lineGetState(client_l, t);
    if (client->phase == kVmessServerPhaseClosing || client->tunnel != t ||
        client->udp_backend_paused == client->udp_source_pause_sent)
        return;
    /* Publish before reentry. Resume may replace the backend and acquire a new
     * hold, or destroy this client; nothing writes state after the callback. */
    client->udp_source_pause_sent = client->udp_backend_paused;
    if (client->udp_source_pause_sent)
        tunnelPrevDownstreamPause(t, client_l);
    else if (! wloopIsQuiescing(getWorkerLoop(lineGetWID(client_l))))
        tunnelPrevDownstreamResume(t, client_l);
}

void vmessserverSetUdpBackendPaused(tunnel_t *t, line_t *remote_l, bool paused)
{
    vmessserver_lstate_t *remote   = lineGetState(remote_l, t);
    line_t               *client_l = remote->client_line;
    if (client_l == NULL || ! tunnelDispatchAdmitCallback(client_l, t) || ! tunnelCanSend(t, remote_l, true))
        return;
    vmessserver_lstate_t *client = lineGetState(client_l, t);
    if (! vmessserverUdpMember(t, client, remote_l))
        return;
    if (remote->backend_paused != paused)
    {
        remote->backend_paused = paused;
        if (paused)
            ++client->paused_backends;
        else
        {
            assert(client->paused_backends != 0);
            --client->paused_backends;
        }
    }
    client->udp_backend_paused = client->paused_backends != 0;
    vmessserverUpdateUdpSourcePause(t, client_l);
}

static void continuePermission(void *userdata)
{
    vmessserver_lstate_t *ls = userdata;
    vmessserverNotifyUdpPermission(ls->tunnel, ls->line);
}

/* Native UDP relays wire pressure to its one current destination. */
void vmessserverNotifyUdpPermission(tunnel_t *t, line_t *client_l)
{
    vmessserver_lstate_t *client = lineGetState(client_l, t);
    assert(! client->packetaddr);
    if (! tunnelCanSend(t, client_l, false))
        return;

    /* A newer suffix may have arrived while the last write was blocked.
     * Its writer will recheck permission after it drains. */
    if (client->response_paused)
        tunnelCancelFeedback(&client->permission_wake);
    else if (tunnelFeedbackPending(&client->response_wake))
        return;
    else if (tunnelNeighborPayloadBlocked(t, client_l, false) || tunnelPressurePending(t, client_l, false))
    {
        if (! tunnelDecide(t,
                           client_l,
                           false,
                           kTunnelDecisionWritable,
                           false,
                           &client->permission_wake,
                           continuePermission,
                           client))
            tunnelFailLine(t, client_l);
        return;
    }
    line_t *line = client->udp_remote_line;
    if (! line || ! lineCanStartWork(line, t) || ! tunnelCanSend(t, line, true))
        return;
    vmessserver_lstate_t *remote = lineGetState(line, t);
    if (remote->backend_pause_sent == client->response_paused)
        return;
    remote->backend_pause_sent = client->response_paused;
    tunnelNextUpstreamPressure(t, line, client->response_paused);
}

void vmessserverHoldPacketWriter(vmessserver_lstate_t *backend)
{
    tunnel_t *t    = backend->tunnel;
    line_t   *line = backend->line;
    tunnelBlockDownstreamPayload(t, line);
    if (! backend->backend_pause_sent && tunnelCanSend(t, line, true))
    {
        backend->backend_pause_sent = true;
        tunnelNextUpstreamPause(t, line);
    }
}

/* Other destinations learn of high water only when they have a reply.
 * WW retains the original datagram until the shared FIFO can take it. */
static tunnel_readiness_t checkReply(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard buf;
    discard plan;

    const vmessserver_lstate_t *backend = lineGetState(line, t);
    if (backend->line_kind == kVmessServerLineKindUdpRemote && backend->client_line)
    {
        const vmessserver_lstate_t *client = lineGetState(backend->client_line, t);
        if (client->replies_throttled && tunnelOutputOpen(t, backend->client_line, false))
            return kPayloadBlocked;
    }
    return kPayloadReady;
}

static void parkReply(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    discard plan;
    vmessserverHoldPacketWriter(lineGetState(line, t));
}

const tunnel_payload_admission_t vmessserverResponseAdmission = {.check = checkReply, .park = parkReply};

static void packetInputDrained(void *userdata)
{
    vmessserver_lstate_t *backend = userdata;
    if (! backend->client_line || ! tunnelDispatchAdmitCallback(backend->client_line, backend->tunnel))
        return;
    vmessserver_lstate_t *client = lineGetState(backend->client_line, backend->tunnel);
    client->reply_resume_due     = true;
    vmessserverSchedulePacketReplies(client);
}

/* The wire's writable turn protects the table. Open the input even for
 * a sealed producer, whose last accepted reply still precedes Finish. */
void vmessserverReleasePacketWriters(vmessserver_lstate_t *client)
{
    tunnel_t                   *t  = client->tunnel;
    const vmessserver_tstate_t *ts = tunnelGetState(t);
    client->replies_throttled      = false;
    client->reply_resume_due       = false;
    for (size_t i = 0; i < ts->packetaddr_max_destinations; ++i)
    {
        line_t *line = client->udp_destinations[i];
        if (! line || ! lineCanStartWork(line, t))
            continue;
        vmessserver_lstate_t *backend = lineGetState(line, t);
        if (tunnelInputBlocked(t, line, false))
        {
            tunnelUnblockDownstreamPayload(t, line);
            tunnelWakePayload(t, line, false);
        }
        if (! backend->backend_pause_sent || ! tunnelCanSend(t, line, true))
            continue;
        if (tunnelReceiverPayloadPending(t, line, false))
        {
            if (! tunnelDecide(t,
                               line,
                               false,
                               kTunnelDecisionInputDrained,
                               false,
                               &backend->permission_wake,
                               packetInputDrained,
                               backend))
                tunnelFailLine(t, line);
            continue;
        }
        tunnelCancelFeedback(&backend->permission_wake);
        backend->backend_pause_sent = false;
        tunnelNextUpstreamResume(t, line);
    }
}

static bool sameTarget(const address_context_t *a, const address_context_t *b)
{
    if (a->port != b->port || ! addresscontextIsIpType(a) || ! addresscontextIsIpType(b) ||
        addresscontextIsIpv4(a) != addresscontextIsIpv4(b))
        return false;
    return addresscontextIsIpv4(a) ? memoryEqual(&a->ip_address.u_addr.ip4.addr, &b->ip_address.u_addr.ip4.addr, 4)
                                   : memoryEqual(&a->ip_address.u_addr.ip6, &b->ip_address.u_addr.ip6, 16);
}

/* A non-NULL result also leaves the client line and its state usable. */
static line_t *getOrCreateRemote(tunnel_t *t, line_t *client_l, vmessserver_lstate_t *client,
                                 const address_context_t *target)
{
    vmessserver_tstate_t *ts   = tunnelGetState(t);
    size_t                slot = 0;
    if (! client->packetaddr)
    {
        if (client->udp_remote_line != NULL)
            return lineCanStartWork(client->udp_remote_line, t) ? client->udp_remote_line : NULL;
    }
    else
    {
        slot = ts->packetaddr_max_destinations;
        for (size_t i = 0; i < ts->packetaddr_max_destinations; ++i)
        {
            line_t *remote = client->udp_destinations[i];
            if (remote == NULL)
            {
                if (slot == ts->packetaddr_max_destinations)
                    slot = i;
            }
            else if (sameTarget(&((vmessserver_lstate_t *) lineGetState(remote, t))->udp_target, target))
                return lineCanStartWork(remote, t) && tunnelCanSend(t, remote, true) ? remote : NULL;
        }
        if (slot == ts->packetaddr_max_destinations)
        {
            vmessserverDrop(client, kVmessServerReasonDestinationCapacity);
            return NULL;
        }
    }
    /* Closing this client must not recreate a backend from a nested callback. */
    if (client->phase == kVmessServerPhaseClosing)
        return NULL;
    assert(addresscontextHasPort(target));
    line_t               *remote_l = lineCreateForTunnel(t, lineGetWID(client_l));
    vmessserver_lstate_t *remote   = lineGetState(remote_l, t);
    vmessserverLinestateInitialize(remote, t, remote_l, kVmessServerLineKindUdpRemote);
    remote->client_line          = client_l;
    remote->client_line_ref_held = true;
    remote->user_handle          = client->user_handle;
    remote->phase                = kVmessServerPhaseUdpConnecting;
    remote->udp_slot             = (uint16_t) slot;
    addresscontextCopy(&remote->udp_target, target);
    lineRef(client_l);
    lineCopyIngressContext(remote_l, client_l);
    vmessserverApplyDestinationContext(remote_l, target, true);
    if (client->packetaddr)
    {
        client->udp_destinations[slot] = remote_l;
        ++client->udp_destination_count;
    }
    else
        client->udp_remote_line = remote_l;
    wid_t wid          = lineGetWID(client_l);
    remote->owned_next = ts->owned_backends[wid];
    if (remote->owned_next != NULL)
        remote->owned_next->owned_prev = remote;
    ts->owned_backends[wid] = remote;
    /* A fresh creator cannot receive reverse Finish before the flow,
     * authentication continuation or parser wake returns. */
    if (client->replies_throttled)
        tunnelBlockDownstreamPayload(t, remote_l);
    tunnelNextUpstreamInit(t, remote_l);
    if ((client->packetaddr ? client->replies_throttled : client->response_paused) &&
        tunnelCanSend(t, client_l, false) && tunnelCanSend(t, remote_l, true))
    {
        remote->backend_pause_sent = true;
        tunnelNextUpstreamPause(t, remote_l);
    }
    return remote_l;
}

bool vmessserverStartUdpBranch(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls, const address_context_t *target)
{
    addresscontextCopy(&ls->udp_target, target);
    ls->phase = kVmessServerPhaseUdpConnecting;
    line_t *remote = getOrCreateRemote(t, l, ls, target);
    if (remote == NULL)
        tunnelCloseFrom(t, l);
    return remote != NULL;
}

bool vmessserverDeliverUdp(tunnel_t *t, line_t *line, vmessserver_lstate_t *ls, sbuf_t *payload, line_t **selected)
{
    /* Native UDP borrows the fixed target. A new backend takes its own
     * copy before Init can close the carrier. Packetaddr targets are IP-only. */
    const address_context_t *target        = &ls->udp_target;
    address_context_t        packet_target = {0};
    if (ls->packetaddr)
    {
        vmess_packet_addr_t address;
        size_t              prefix = 0;
        if (vmessPacketAddrDecode(sbufGetRawPtr(payload), sbufGetLength(payload), &address, &prefix) != kWCryptoOk)
        {
            vmessserverReason(ls, kVmessServerReasonPacketAddr);
            lineReuseBuffer(line, payload);
            tunnelCloseFrom(t, line);
            return false;
        }
        ip_addr_t ip = {0};
        ip.type      = address.address_type == kVmessAtypIpv4 ? IPADDR_TYPE_V4 : IPADDR_TYPE_V6;
        memoryCopy(address.address_type == kVmessAtypIpv4 ? (void *) &ip.u_addr.ip4.addr : (void *) &ip.u_addr.ip6,
                   address.address,
                   address.address_type == kVmessAtypIpv4 ? 4 : 16);
        addresscontextSetIpPort(&packet_target, &ip, address.port);
        target = &packet_target;
        sbufShiftRight(payload, prefix);
    }
    buffer_pool_t *pool = lineGetBufferPool(line);
    line_t        *remote = getOrCreateRemote(t, line, ls, target);
    *selected             = remote;
    if (remote == NULL)
    {
        bufferpoolReuseBuffer(pool, payload);
        /* A rejected packetaddr destination leaves its siblings and
         * the carrier available for further datagrams. */
        if (ls->packetaddr)
            return true;
        tunnelCloseFrom(t, line);
        return false;
    }
    vmessserver_tstate_t *ts = tunnelGetState(t);
    atomicAddU64(&ts->stats.rx_application_bytes, sbufGetLength(payload));
    tunnelNextUpstreamPayload(t, remote, payload);
    return true;
}
