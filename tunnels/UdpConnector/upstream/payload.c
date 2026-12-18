#include "structure.h"

#include "loggers/network_logger.h"

#include "loggers/dns_logger.h"

typedef enum udpconnector_packet_peer_result_e
{
    kUdpConnectorPacketPeerReady = 0,
    kUdpConnectorPacketPeerConsumed
} udpconnector_packet_peer_result_e;

static void handleQueueOverflow(tunnel_t *t, line_t *l, udpconnector_lstate_t *ls, sbuf_t *buf)
{
    const buffer_budget_cost_t used = bufferbudgetGetUsage(&ls->write_budget);
    size_t                     incoming_charge;
    if (sbufTryGetQueueCharge(buf, &incoming_charge))
        LOGE("UdpConnector: closing connection: write retention admission refused "
             "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
             used.bytes,
             sbufGetLength(buf),
             (unsigned) kUdpMaxPauseQueueSize,
             used.charge,
             incoming_charge,
             (unsigned) kUdpMaxPauseQueueSize);
    else
        LOGE("UdpConnector: closing connection: incoming write allocation charge is unrepresentable "
             "(incoming_bytes=%zu)",
             sbufGetLength(buf));

    lineReuseBuffer(l, buf);
    tunnelCloseFrom(t, l, udpconnectorLinestateDestroy);
}

static bool queueWrite(tunnel_t *t, line_t *l, udpconnector_lstate_t *ls, buffer_queue_t *queue, sbuf_t *buf)
{
    if (UNLIKELY(! udpconnectorQueueWrite(ls, queue, &buf)))
    {
        handleQueueOverflow(t, l, ls, buf);
        return false;
    }
    if (! ls->queue_pause_sent && (bufferbudgetGetUsage(&ls->write_budget).bytes >= kUdpMinPauseQueueSize ||
                                   bufferbudgetGetUsage(&ls->write_budget).charge >= kUdpMinPauseQueueSize))
    {
        ls->queue_pause_sent = true;
        tunnelPrevDownStreamPause(t, l);
    }
    return true;
}

static void udpconnectorPacketDnsRequestDestroy(udpconnector_packet_dns_request_t *request)
{
    memoryFree(request->domain);
    memoryFree(request);
}

static void udpconnectorPacketDnsRequestLink(udpconnector_lstate_t *ls, udpconnector_packet_dns_request_t *request)
{
    request->prev = NULL;
    request->next = ls->packet_dns_requests;

    if (ls->packet_dns_requests != NULL)
    {
        ls->packet_dns_requests->prev = request;
    }

    ls->packet_dns_requests = request;
}

static void udpconnectorPacketDnsRequestUnlink(udpconnector_lstate_t *ls, udpconnector_packet_dns_request_t *request)
{
    if (request->prev != NULL)
    {
        request->prev->next = request->next;
    }
    else if (ls->packet_dns_requests == request)
    {
        ls->packet_dns_requests = request->next;
    }

    if (request->next != NULL)
    {
        request->next->prev = request->prev;
    }

    request->prev = NULL;
    request->next = NULL;
}

static bool udpconnectorWriteUsingBinding(line_t *l, udpconnector_tstate_t *ts, udpconnector_lstate_t *ls,
                                          udpconnector_binding_t *binding, sbuf_t *buf)
{
    assert(udpconnectorBindingCanSend(binding));
    assert(ls->idle_handle != NULL);

    localidletableKeepIdleItemForAtleast(udpconnectorGetLineIdleTable(ts, l), ls->idle_handle, kUdpKeepExpireTime);

    if (LIKELY(wioWriteDatagram(binding->socket->io, buf, &binding->peer_addr) >= 0))
        return true;

    /* A direct DNS completion can have settled close on this write's
     * return. Its request still pins the allocation, but all links are
     * gone. Inside a callback a terminal socket still owns its bindings. */
    if (ls->bindings_head == NULL)
        return false;
    udpconnector_pool_socket_t *sock = binding->socket;
    if (! wioIsClosed(sock->io))
        return true; // One datagram failed. The socket remains usable.

    /* Stop admission on every affected line now, including sends which
     * would otherwise select a different socket in packet balance mode.
     * The close notification detaches their resources before any Finish. */
    c_foreach(it, udpconnector_peer_binding_map, sock->peer_map) it.ref->second->ls->socket_lost = true;
    return false;
}

static udpconnector_binding_t *udpconnectorSelectSendBinding(tunnel_t *t, line_t *l, udpconnector_tstate_t *ts,
                                                             udpconnector_lstate_t *ls, const sockaddr_u *peer_addr)
{
    if (ts->balance_mode == kUdpConnectorBalanceModeConnection || ls->route_destination_pinned)
    {
        udpconnector_binding_t *binding = ls->fixed_binding;
        assert(binding != NULL && binding->active);
        return udpconnectorBindingCanSend(binding) ? binding : NULL;
    }

    return udpconnectorAcquireBinding(t, l, ls, peer_addr);
}

static void udpconnectorWriteToPeer(tunnel_t *t, line_t *l, udpconnector_tstate_t *ts, udpconnector_lstate_t *ls,
                                    sbuf_t *buf, const sockaddr_u *peer_addr)
{
    udpconnector_binding_t *binding = udpconnectorSelectSendBinding(t, l, ts, ls, peer_addr);
    if (binding == NULL)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    discard udpconnectorWriteUsingBinding(l, ts, ls, binding, buf);
}

static void releaseQueuedSender(void *userdata)
{
    udpconnector_lstate_t *ls = userdata;
    assert(ls->queue_pause_sent);
    if (ls->socket_lost || bufferbudgetGetUsage(&ls->write_budget).charge > 0 ||
        udpconnectorGetLineWorkerPool(tunnelGetState(ls->tunnel), ls->line)->quiescing)
        return;
    ls->queue_pause_sent = false;
    tunnelPrevDownStreamResume(ls->tunnel, ls->line);
}

static void udpconnectorMaybeResumeQueuedSender(udpconnector_lstate_t *ls)
{
    // Older input can still open a new DNS queue after this lookup settles.
    if (ls->queue_pause_sent && bufferbudgetGetUsage(&ls->write_budget).charge == 0)
    {
        const bool admitted = tunnelAfterFeedback(ls->line, &ls->write_feedback, releaseQueuedSender, ls);
        discard    admitted; // Quiescence keeps the hold through owner drain.
    }
}

static void udpconnectorPacketDestinationDropPending(udpconnector_lstate_t             *ls,
                                                     udpconnector_packet_destination_t *cache)
{
    while (bufferqueueGetEntryCount(&cache->pending_queue) > 0)
        lineReuseBuffer(ls->line, udpconnectorPopWrite(ls, &cache->pending_queue));
    bufferqueueDestroy(&cache->pending_queue);
    cache->pending_queue = bufferqueueCreate(kUdpPauseQueueCapacity);
    bufferqueueAttachBudget(&cache->pending_queue, &ls->write_budget);
}

static void udpconnectorPacketDestinationFail(udpconnector_lstate_t *ls, udpconnector_packet_destination_t *cache)
{
    cache->resolving   = false;
    cache->has_context = false;
    addresscontextReset(&cache->dest_ctx);
    udpconnectorPacketDestinationDropPending(ls, cache);
    udpconnectorMaybeResumeQueuedSender(ls);
}

static bool udpconnectorFlushPacketDestinationQueue(tunnel_t *t, line_t *l, udpconnector_tstate_t *ts,
                                                    udpconnector_lstate_t *ls, udpconnector_packet_destination_t *cache)
{
    sockaddr_u              peer_addr = addresscontextToSockAddr(&cache->dest_ctx);
    udpconnector_binding_t *binding   = udpconnectorSelectSendBinding(t, l, ts, ls, &peer_addr);
    if (binding == NULL)
    {
        LOGE("UdpConnector: failed to acquire a UDP binding for resolved packet destination");
        udpconnectorPacketDestinationFail(ls, cache);
        return true; // Only this destination failed, the queue has settled.
    }

    while (bufferqueueGetEntryCount(&cache->pending_queue) > 0)
    {
        sbuf_t *buf = udpconnectorPopWrite(ls, &cache->pending_queue);
        if (! udpconnectorWriteUsingBinding(l, ts, ls, binding, buf))
            return false;
    }

    udpconnectorMaybeResumeQueuedSender(ls);
    return true;
}

static void udpconnectorOnPacketDnsResolved(void *userdata, int status, const char *error,
                                            const dns_resolved_addr_t *addrs, size_t naddrs)
{
    udpconnector_packet_dns_request_t *request = userdata;
    line_t                            *line    = request->line;

    // Every teardown marks linked requests cancelled before clearing the slot.
    if (request->cancelled)
    {
        lineUnref(line);
        udpconnectorPacketDnsRequestDestroy(request);
        return;
    }

    assert(lineIsAlive(line));
    tunnel_t                  *t  = request->tunnel;
    udpconnector_lstate_t     *ls = lineGetState(line, t);
    udpconnector_tstate_t     *ts = tunnelGetState(t);
    const dns_resolved_addr_t *selected;

    udpconnectorPacketDnsRequestUnlink(ls, request);

    assert(request->destination_index < ls->packet_destinations_count);
    assert(ls->packet_destinations != NULL);

    udpconnector_packet_destination_t *cache = &ls->packet_destinations[request->destination_index];
    cache->resolving                         = false;

    if (asyncdnsStatusIsShutdown(status) || ls->socket_lost || ! lineCanStartWork(line, t) ||
        udpconnectorGetLineWorkerPool(ts, line)->quiescing)
    {
        /* Provider quiescence can cancel while the borrowed application line
         * is still alive. Settle retention without Resume or new work. */
        cache->resolving   = false;
        cache->has_context = false;
        addresscontextReset(&cache->dest_ctx);
        udpconnectorPacketDestinationDropPending(ls, cache);
        lineUnref(line);
        udpconnectorPacketDnsRequestDestroy(request);
        return;
    }

    if (status != ARES_SUCCESS || naddrs == 0)
    {
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "UdpConnector: async dns resolve failed for %s: %s",
                    request->domain,
                    error != NULL ? error : ares_strerror(status));
        udpconnectorPacketDestinationFail(ls, cache);
        lineUnref(line);
        udpconnectorPacketDnsRequestDestroy(request);
        return;
    }

    selected = udpconnectorSelectResolvedAddress(addrs, naddrs, request->strategy);
    if (! udpconnectorApplyResolvedAddress(&cache->dest_ctx, selected))
    {
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "UdpConnector: async dns resolve returned no usable address for %s",
                    request->domain);
        udpconnectorPacketDestinationFail(ls, cache);
        lineUnref(line);
        udpconnectorPacketDnsRequestDestroy(request);
        return;
    }

    cache->has_context = true;
    discard udpconnectorFlushPacketDestinationQueue(t, line, ts, ls, cache);

    lineUnref(line);
    udpconnectorPacketDnsRequestDestroy(request);
}

static bool udpconnectorStartPacketDnsResolve(tunnel_t *t, line_t *l, udpconnector_lstate_t *ls,
                                              udpconnector_packet_destination_t *cache, uint32_t destination_index)
{
    udpconnector_tstate_t *ts       = tunnelGetState(t);
    address_context_t     *dest_ctx = &cache->dest_ctx;
    udpconnector_worker_pool_t *pool     = udpconnectorGetLineWorkerPool(ts, l);
    if (UNLIKELY(pool->quiescing))
    {
        return false;
    }

    if (dest_ctx->domain == NULL || ! addresscontextHasPort(dest_ctx))
    {
        LOGE("UdpConnector: packet destination domain or port is not ready");
        return false;
    }

    udpconnector_packet_dns_request_t *request     = memoryAllocate(sizeof(*request));
    char                              *domain_copy = stringDuplicate(dest_ctx->domain);
    *request                                       = (udpconnector_packet_dns_request_t) {
                                              .tunnel            = t,
                                              .line              = l,
                                              .domain            = domain_copy,
                                              .destination_index = destination_index,
                                              .port              = dest_ctx->port,
                                              .strategy          = ts->domain_strategy,
                                              .cancelled         = false,
                                              .prev              = NULL,
                                              .next              = NULL,
    };

    lineRef(l);
    udpconnectorPacketDnsRequestLink(ls, request);
    cache->resolving = true;

    char service[6];
    snprintf(service, sizeof(service), "%u", (unsigned) request->port);
    int rc = domainresolverTunnelResolveRawWithStrategy(ts->domain_resolver_tunnel,
                                                        l,
                                                        request->domain,
                                                        service,
                                                        SOCK_DGRAM,
                                                        (enum domain_strategy) request->strategy,
                                                        udpconnectorOnPacketDnsResolved,
                                                        request);
    if (rc != ARES_SUCCESS)
    {
        udpconnectorPacketDnsRequestUnlink(ls, request);
        cache->resolving = false;
        lineUnref(l);
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "UdpConnector: failed to start packet async dns resolve for %s: %s",
                    request->domain,
                    ares_strerror(rc));
        udpconnectorPacketDnsRequestDestroy(request);
        return false;
    }

    return true;
}

static void udpconnectorBuildPacketDestinationContext(tunnel_t *t, line_t *l, udpconnector_lstate_t *ls,
                                                      uint32_t destination_index, address_context_t *dest_ctx)
{
    udpconnector_tstate_t                 *ts = tunnelGetState(t);
    const domainresolver_datagram_route_t *route =
        ts->mutable_packet_routes ? domainresolverCurrentDatagramRoute(ts->domain_resolver_tunnel, l) : NULL;
    const address_context_t *src_ctx       = route != NULL ? &route->source : lineGetSourceAddressContext(l);
    const address_context_t *line_dest_ctx = route != NULL ? &route->destination : lineGetDestinationAddressContext(l);
    const dynamic_value_t   *dest_addr_selected = &ts->dest_addr_selected;
    const dynamic_value_t   *dest_port_selected = &ts->dest_port_selected;
    const address_context_t *constant_dest_addr = &ts->constant_dest_addr;
    uint16_t                 random_dest_port_x = ts->random_dest_port_x;
    uint16_t                 random_dest_port_y = ts->random_dest_port_y;
    const udpconnector_destination_t *selected_destination =
        ts->destinations_count > 0 ? &ts->destinations[destination_index] : NULL;

    addresscontextCopy(dest_ctx, &ls->packet_base_dest_ctx);

    if (selected_destination != NULL)
    {
        dest_addr_selected = &selected_destination->dest_addr_selected;
        dest_port_selected = &selected_destination->dest_port_selected;
        constant_dest_addr = &selected_destination->constant_dest_addr;
        random_dest_port_x = selected_destination->random_dest_port_x;
        random_dest_port_y = selected_destination->random_dest_port_y;
    }

    udpconnectorSetupDestinationAddress(dest_addr_selected, constant_dest_addr, dest_ctx, line_dest_ctx, src_ctx);
    udpconnectorSetupDestinationPort(dest_port_selected,
                                     constant_dest_addr,
                                     random_dest_port_x,
                                     random_dest_port_y,
                                     dest_ctx,
                                     line_dest_ctx,
                                     src_ctx);
    addresscontextSetOnlyProtocol(dest_ctx, IP_PROTO_UDP);
}

static udpconnector_packet_destination_t *udpconnectorSelectPacketDestination(tunnel_t *t, udpconnector_lstate_t *ls,
                                                                              uint32_t *destination_index)
{
    udpconnector_tstate_t *ts = tunnelGetState(t);

    *destination_index = udpconnectorSelectWeightedDestinationIndex(ts);
    assert(ls->packet_destinations != NULL);
    assert(*destination_index < ls->packet_destinations_count);

    return &ls->packet_destinations[*destination_index];
}

static bool udpconnectorPacketContextsSelectSamePeer(const address_context_t *left, const address_context_t *right)
{
    if (left->port != right->port)
    {
        return false;
    }

    const bool left_concrete  = addresscontextCanConvertToSockAddr(left);
    const bool right_concrete = addresscontextCanConvertToSockAddr(right);
    if (left_concrete && right_concrete)
    {
        return ipAddrEqualsExact(&left->ip_address, &right->ip_address);
    }
    if (! left_concrete && right_concrete)
    {
        return false;
    }
    if (left->domain != NULL && left->domain_len > 0 && right->domain != NULL && right->domain_len > 0)
    {
        return stringAsciiCaseEquals(left->domain, right->domain);
    }
    return false;
}

static udpconnector_packet_peer_result_e udpconnectorSelectPacketPeer(tunnel_t *t, line_t *l, udpconnector_lstate_t *ls,
                                                                      sbuf_t *buf, sockaddr_u *peer_addr)
{
    udpconnector_tstate_t             *ts = tunnelGetState(t);
    uint32_t                           destination_index;
    udpconnector_packet_destination_t *cache = udpconnectorSelectPacketDestination(t, ls, &destination_index);

    const udpconnector_destination_t *selected_destination =
        ts->destinations_count > 0 ? &ts->destinations[destination_index] : NULL;
    const dynamic_value_t *dest_addr_selected =
        selected_destination != NULL ? &selected_destination->dest_addr_selected : &ts->dest_addr_selected;
    const dynamic_value_t *dest_port_selected =
        selected_destination != NULL ? &selected_destination->dest_port_selected : &ts->dest_port_selected;
    const bool uses_line_context = udpconnectorDestinationUsesLineContext(dest_addr_selected, dest_port_selected);

    if (uses_line_context)
    {
        address_context_t current = {0};
        udpconnectorBuildPacketDestinationContext(t, l, ls, destination_index, &current);

        if (cache->resolving)
        {
            const bool same_peer = udpconnectorPacketContextsSelectSamePeer(&cache->dest_ctx, &current);
            addresscontextReset(&current);
            if (! same_peer)
            {
                /* One destination slot owns one in-flight DNS request. Never
                 * enqueue bytes for a newer mutable context behind the old
                 * request, because its completion would send them to the old
                 * peer. The later datagram is intentionally dropped. */
                lineReuseBuffer(l, buf);
                return kUdpConnectorPacketPeerConsumed;
            }
        }
        else
        {
            if (cache->has_context && udpconnectorPacketContextsSelectSamePeer(&cache->dest_ctx, &current))
            {
                addresscontextReset(&current);
            }
            else
            {
                if (cache->has_context)
                {
                    addresscontextReset(&cache->dest_ctx);
                }
                cache->dest_ctx = addresscontextSnapshot(&current);
                addresscontextReset(&current);
                cache->has_context = true;
            }
        }
    }
    else if (! cache->has_context)
    {
        udpconnectorBuildPacketDestinationContext(t, l, ls, destination_index, &cache->dest_ctx);
        cache->has_context = true;
    }

    if (! addresscontextHasPort(&cache->dest_ctx))
    {
        LOGE("UdpConnector: packet destination port is not initialized");
        lineReuseBuffer(l, buf);
        return kUdpConnectorPacketPeerConsumed;
    }

    if (addresscontextIsDomain(&cache->dest_ctx) && ! addresscontextIsDomainResolved(&cache->dest_ctx))
    {
        udpconnector_worker_pool_t *pool = udpconnectorGetLineWorkerPool(ts, l);
        if (UNLIKELY(pool->quiescing))
        {
            lineReuseBuffer(l, buf);
            return kUdpConnectorPacketPeerConsumed;
        }
        if (! ts->dns_policy.resolve)
        {
            LOGE("UdpConnector: unresolved packet destination while DNS resolution is disabled");
            lineReuseBuffer(l, buf);
            return kUdpConnectorPacketPeerConsumed;
        }
        if (! queueWrite(t, l, ls, &cache->pending_queue, buf))
        {
            return kUdpConnectorPacketPeerConsumed;
        }

        if (! cache->resolving && ! udpconnectorStartPacketDnsResolve(t, l, ls, cache, destination_index))
        {
            udpconnectorPacketDestinationFail(ls, cache);
        }

        return kUdpConnectorPacketPeerConsumed;
    }

    if (! addresscontextCanConvertToSockAddr(&cache->dest_ctx))
    {
        LOGE("UdpConnector: packet destination address is not initialized");
        lineReuseBuffer(l, buf);
        return kUdpConnectorPacketPeerConsumed;
    }

    *peer_addr = addresscontextToSockAddr(&cache->dest_ctx);
    return kUdpConnectorPacketPeerReady;
}

void udpconnectorTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    udpconnector_tstate_t *ts = tunnelGetState(t);
    udpconnector_lstate_t *ls = lineGetState(l, t);

    if (ls->socket_lost)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (! ls->route_destination_pinned && ts->balance_mode == kUdpConnectorBalanceModePacket)
    {
        sockaddr_u peer_addr;

        if (udpconnectorSelectPacketPeer(t, l, ls, buf, &peer_addr) == kUdpConnectorPacketPeerConsumed)
        {
            return;
        }

        udpconnectorWriteToPeer(t, l, ts, ls, buf, &peer_addr);
        return;
    }

    udpconnectorWriteToPeer(t, l, ts, ls, buf, &ls->peer_addr);
}

#if defined(UDPCONNECTOR_POOL_TEST_HOOKS)
udpconnector_packet_dns_request_t *udpconnectorTestCreatePacketDnsRequest(tunnel_t *t, line_t *line, uint32_t index)
{
    udpconnector_lstate_t             *ls      = lineGetState(line, t);
    udpconnector_packet_dns_request_t *request = memoryAllocate(sizeof(*request));
    *request                                   = (udpconnector_packet_dns_request_t) {
                                          .tunnel            = t,
                                          .line              = line,
                                          .domain            = stringDuplicate("quiesce.test"),
                                          .destination_index = index,
    };
    lineRef(line);
    udpconnectorPacketDnsRequestLink(ls, request);
    return request;
}

void udpconnectorTestCompletePacketDnsShutdown(udpconnector_packet_dns_request_t *request)
{
    udpconnectorOnPacketDnsResolved(request, ARES_ECANCELLED, NULL, NULL, 0);
}

bool udpconnectorTestFlushPacketDestinationQueue(tunnel_t *t, line_t *l, uint32_t destination_index)
{
    udpconnector_lstate_t *ls = lineGetState(l, t);
    assert(destination_index < ls->packet_destinations_count);
    return udpconnectorFlushPacketDestinationQueue(
        t, l, tunnelGetState(t), ls, &ls->packet_destinations[destination_index]);
}
#endif
