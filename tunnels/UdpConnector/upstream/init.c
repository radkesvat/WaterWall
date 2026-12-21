#include "structure.h"

#include "loggers/network_logger.h"

uint32_t udpconnectorSelectWeightedDestinationIndex(const udpconnector_tstate_t *ts)
{
    if (ts->destinations_count == 0)
    {
        return 0;
    }

    assert(ts->destinations_weight_total > 0);

    uint64_t pick       = fastRand64() % ts->destinations_weight_total;
    uint64_t cumulative = 0;

    for (uint32_t i = 0; i < ts->destinations_count; ++i)
    {
        cumulative += ts->destinations[i].weight;
        if (pick < cumulative)
        {
            return i;
        }
    }

    return ts->destinations_count - 1;
}

void udpconnectorSetupDestinationAddress(const dynamic_value_t   *dest_addr_selected,
                                         const address_context_t *constant_dest_addr, address_context_t *dest_ctx,
                                         const address_context_t *original_dest_ctx, const address_context_t *src_ctx)
{
    switch (dest_addr_selected->status)
    {
    case kDvsFromSource:
        addresscontextCopy(dest_ctx, src_ctx);
        break;
    case kDvsConstant:
        addresscontextCopy(dest_ctx, constant_dest_addr);
        break;
    case kDvsFromDest:
        addresscontextCopy(dest_ctx, original_dest_ctx);
        break;
    default:
        break;
    }
}

void udpconnectorSetupDestinationPort(const dynamic_value_t   *dest_port_selected,
                                      const address_context_t *constant_dest_addr, uint16_t random_dest_port_x,
                                      uint16_t random_dest_port_y, address_context_t *dest_ctx,
                                      const address_context_t *original_dest_ctx, const address_context_t *src_ctx)
{
    switch (dest_port_selected->status)
    {
    case kDvsFromSource:
        addresscontextSetPort(dest_ctx, src_ctx->port);
        break;
    case kDvsConstant:
        addresscontextSetPort(dest_ctx, constant_dest_addr->port);
        break;
    case kDvsRandom:
        addresscontextSetPort(dest_ctx,
                              (fastRand() % (random_dest_port_y - random_dest_port_x + 1)) + random_dest_port_x);
        break;
    case kDvsFromDest:
        addresscontextSetPort(dest_ctx, original_dest_ctx->port);
        break;
    default:
        break;
    }
}

const dns_resolved_addr_t *udpconnectorSelectResolvedAddress(const dns_resolved_addr_t *addrs, size_t naddrs,
                                                             int strategy)
{
    return dnsstrategySelectResolvedAddress(addrs, naddrs, (enum domain_strategy) strategy);
}

bool udpconnectorApplyResolvedAddress(address_context_t *dest_ctx, const dns_resolved_addr_t *resolved)
{
    return dnsstrategyApplyResolvedAddress(dest_ctx, resolved);
}

static void udpconnectorSeedPacketDestinationCache(udpconnector_tstate_t *ts, udpconnector_lstate_t *ls,
                                                   const address_context_t *dest_ctx)
{
    if (ts->balance_mode != kUdpConnectorBalanceModePacket)
    {
        return;
    }

    assert(ls->packet_destinations != NULL);
    assert(ls->packet_initial_destination_index < ls->packet_destinations_count);
    udpconnector_packet_destination_t *cache = &ls->packet_destinations[ls->packet_initial_destination_index];
    assert(! cache->has_context);
    cache->dest_ctx    = addresscontextSnapshot(dest_ctx);
    cache->has_context = true;
}

static bool udpconnectorSelectInitialDestination(tunnel_t *connector, line_t *l,
                                                 udpconnector_domain_resolver_lstate_t *ls)
{
    udpconnector_tstate_t                 *ts                         = tunnelGetState(connector);
    address_context_t                     *dest_ctx                   = lineGetDestinationAddressContext(l);
    address_context_t                     *src_ctx                    = lineGetSourceAddressContext(l);
    const dynamic_value_t                 *dest_addr_selected         = &ts->dest_addr_selected;
    const dynamic_value_t                 *dest_port_selected         = &ts->dest_port_selected;
    const address_context_t               *constant_dest_addr         = &ts->constant_dest_addr;
    uint16_t                               random_dest_port_x         = ts->random_dest_port_x;
    uint16_t                               random_dest_port_y         = ts->random_dest_port_y;
    uint32_t                               selected_destination_index = udpconnectorSelectWeightedDestinationIndex(ts);
    const udpconnector_destination_t      *selected_destination =
        ts->destinations_count > 0 ? &ts->destinations[selected_destination_index] : NULL;

    ls->route_destination_pinned = addresscontextDestinationIsPinned(dest_ctx);
    if (ls->route_destination_pinned && (! addresscontextIsValid(dest_ctx) || ! addresscontextHasPort(dest_ctx)))
    {
        LOGE("UdpConnector: pinned destination requires a valid address and port");
        return false;
    }
    if (addresscontextSelectTransport(dest_ctx, kAddressContextTransportUdp) == 0)
    {
        tunnelLogTransportRefusal(connector, dest_ctx, kAddressContextTransportUdp);
        return false;
    }

    if (ls->route_destination_pinned)
    {
        addresscontextSetDestinationPinned(dest_ctx, false);
        return true;
    }

    if (ts->balance_mode == kUdpConnectorBalanceModePacket)
    {
        ls->packet_base_dest_ctx             = addresscontextSnapshot(dest_ctx);
        ls->packet_initial_destination_index = selected_destination_index;
    }

    if (selected_destination != NULL)
    {
        dest_addr_selected = &selected_destination->dest_addr_selected;
        dest_port_selected = &selected_destination->dest_port_selected;
        constant_dest_addr = &selected_destination->constant_dest_addr;
        random_dest_port_x = selected_destination->random_dest_port_x;
        random_dest_port_y = selected_destination->random_dest_port_y;
    }

    address_context_t original_dest_ctx = {0};
    addresscontextCopy(&original_dest_ctx, dest_ctx);

    udpconnectorSetupDestinationAddress(dest_addr_selected, constant_dest_addr, dest_ctx, &original_dest_ctx, src_ctx);
    udpconnectorSetupDestinationPort(dest_port_selected,
                                     constant_dest_addr,
                                     random_dest_port_x,
                                     random_dest_port_y,
                                     dest_ctx,
                                     &original_dest_ctx,
                                     src_ctx);
    addresscontextSetOnlyProtocol(dest_ctx, IP_PROTO_UDP);
    addresscontextReset(&original_dest_ctx);

    if (! addresscontextHasPort(dest_ctx))
    {
        LOGE("UdpConnector: destination port is not initialized");
        return false;
    }

    return true;
}

bool udpconnectorDomainResolverPrepare(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate)
{
    udpconnector_domain_resolver_lstate_t *ls = user_lstate;
    if (! udpconnectorSelectInitialDestination(connector, l, ls))
        return false;

    /* A Router or a queued datagram can restore a different route before
     * lookup submission, the DNS answer or the next Init. Own this choice
     * independently of later per-packet destination selection. */
    const udpconnector_tstate_t *ts   = tunnelGetState(connector);
    address_context_t           *dest = lineGetDestinationAddressContext(l);
    addresscontextSetDomainStrategy(dest, (enum domain_strategy) ts->domain_strategy);
    ls->initial_datagram_destination = addresscontextSnapshot(dest);
    const bool capture_routes        = ts->mutable_packet_routes && ! ls->route_destination_pinned;
    if (capture_routes || ! addresscontextCanConvertToSockAddr(dest))
        domainresolverPrepareDatagrams(resolver, l, &ls->initial_datagram_destination, capture_routes);
    return true;
}

void udpconnectorDomainResolverUserStateDestroy(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate)
{
    discard resolver;
    discard connector;
    discard l;

    udpconnector_domain_resolver_lstate_t *ls = user_lstate;
    addresscontextReset(&ls->initial_datagram_destination);
    addresscontextReset(&ls->packet_base_dest_ctx);
}

void udpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l)))
    {
        LOGF("UdpConnector: worker packet line reached an L4-only node");
        abortProgramNow(1);
    }

    udpconnector_tstate_t                 *ts = tunnelGetState(t);
    udpconnector_lstate_t                 *ls = lineGetState(l, t);
    udpconnector_domain_resolver_lstate_t *resolver_ls =
        domainresolverTunnelGetUserLineState(ts->domain_resolver_tunnel, l);

    if (UNLIKELY(! udpconnectorLinestateInitialize(ls, t, l)))
    {
        LOGE("UdpConnector: failed to initialize per-line packet destination state");
        goto fail;
    }
    if (UNLIKELY(resolver_ls == NULL))
    {
        LOGF("UdpConnector: internal DomainResolver prepare state is missing");
        abortProgramNow(1);
    }

    const address_context_t *dest_ctx = &resolver_ls->initial_datagram_destination;
    ls->route_destination_pinned      = resolver_ls->route_destination_pinned;

    if (! ls->route_destination_pinned && ts->balance_mode == kUdpConnectorBalanceModePacket)
    {
        addresscontextCopy(&ls->packet_base_dest_ctx, &resolver_ls->packet_base_dest_ctx);
        ls->packet_initial_destination_index = resolver_ls->packet_initial_destination_index;
    }

    if (! addresscontextCanConvertToSockAddr(dest_ctx) || ! addresscontextHasPort(dest_ctx))
    {
        LOGE("UdpConnector: destination address or port is not initialized");
        goto fail;
    }

    sockaddr_u addr = addresscontextToSockAddr(dest_ctx);
    ls->peer_addr   = addr;

    udpconnector_worker_pool_t *worker_pool = udpconnectorGetLineWorkerPool(ts, l);
    if (UNLIKELY(worker_pool->quiescing))
    {
        goto fail;
    }

    local_idle_table_t *table = udpconnectorTryEnsureWorkerIdleTable(worker_pool);
    if (UNLIKELY(table == NULL))
        goto fail;

    ls->line_idle_id = ++worker_pool->next_line_idle_id;
    ls->idle_handle  = localidletableCreateItem(
        table, (hash_t) ls->line_idle_id, ls, udpconnectorOnIdleConnectionExpire, kUdpInitExpireTime);
    if (UNLIKELY(ls->idle_handle == NULL))
    {
        LOGE("UdpConnector: failed to register idle item for line");
        goto fail;
    }

    udpconnector_binding_t *binding = udpconnectorAcquireBinding(t, l, ls, &addr);

    if (UNLIKELY(binding == NULL))
    {
        LOGE("UdpConnector: failed to acquire UDP socket binding");
        goto fail;
    }

    udpconnectorSeedPacketDestinationCache(ts, ls, dest_ctx);

    /* The embedded resolver holds application input until this Init returns. */
    ls->established = true;
    tunnelPrevDownstreamEst(t, l);
    return;

fail:
    tunnelCloseFrom(t, l, udpconnectorLinestateDestroy);
}
