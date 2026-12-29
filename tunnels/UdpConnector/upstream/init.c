#include "structure.h"

#include "loggers/network_logger.h"

#if defined(UDPCONNECTOR_TEST_HOOKS)
uint64_t (*g_udpconnector_test_draw)(uint64_t total);
#endif

static const udpconnector_destination_t *selectConnectionTarget(const udpconnector_tstate_t *ts)
{
    if (ts->destinations_count == 1)
        return ts->destinations;

    uint64_t                          pick     = udpconnectorDraw(ts->destinations_weight_total);
    const udpconnector_destination_t *selector = ts->destinations;
    while (pick >= selector->weight)
    {
        pick -= selector->weight;
        ++selector;
    }
    return selector;
}

static address_context_t prepareEndpoint(const udpconnector_destination_t *selector, const address_context_t *source,
                                         const address_context_t *destination)
{
    const address_context_t *address = &selector->constant_dest_addr;
    if (selector->dest_addr_selected.status == kDvsFromSource)
        address = source;
    else if (selector->dest_addr_selected.status == kDvsFromDest)
        address = destination;

    address_context_t endpoint = addresscontextSnapshot(address);
    switch (selector->dest_port_selected.status)
    {
    case kDvsFromSource:
        endpoint.port = source->port;
        break;
    case kDvsFromDest:
        endpoint.port = destination->port;
        break;
    case kDvsRandom:
        endpoint.port = (uint16_t) fastRandRange32(selector->random_dest_port_x, selector->random_dest_port_y);
        break;
    default:
        assert(selector->dest_port_selected.status == kDvsConstant);
        endpoint.port = selector->constant_dest_addr.port;
        break;
    }
    return endpoint;
}

bool udpconnectorPrepareTargets(tunnel_t *connector, line_t *line, udpconnector_domain_resolver_lstate_t *prepared)
{
    const udpconnector_tstate_t *ts          = tunnelGetState(connector);
    const address_context_t     *source      = lineGetSourceAddressContext(line);
    address_context_t           *destination = lineGetDestinationAddressContext(line);
    const bool                   pinned      = addresscontextDestinationIsPinned(destination);
    if (pinned && (! addresscontextIsValid(destination) || ! addresscontextHasPort(destination)))
    {
        LOGE("UdpConnector: pinned destination requires a valid address and port");
        return false;
    }
    if (! addresscontextSelectTransport(destination, kAddressContextTransportUdp))
    {
        tunnelLogTransportRefusal(connector, destination, kAddressContextTransportUdp);
        return false;
    }

    const bool     packet = ! pinned && ts->balance_mode == kUdpConnectorBalanceModePacket;
    const uint32_t count  = packet ? ts->destinations_count : 1;
    size_t         size;
    if (! memoryTryComputeArraySize(count, sizeof(*prepared->endpoints), &size))
    {
        LOGE("UdpConnector: prepared endpoint array size is not representable");
        return false;
    }

    *prepared = (udpconnector_domain_resolver_lstate_t) {
        .count     = count,
        .endpoints = memoryAllocate(size),
    };
    if (! pinned)
        prepared->selectors = packet ? ts->destinations : selectConnectionTarget(ts);

    // Every selector sees the same logical flow. Only the transport and
    // consumed pin are published back to the line, never a physical peer.
    for (uint32_t i = 0; i < count; ++i)
    {
        address_context_t *endpoint = &prepared->endpoints[i];
        *endpoint                   = pinned ? addresscontextSnapshot(destination)
                                             : prepareEndpoint(&prepared->selectors[i], source, destination);
        addresscontextSetOnlyProtocol(endpoint, IP_PROTO_UDP);
        addresscontextSetDestinationPinned(endpoint, false);
        addresscontextSetDomainStrategy(endpoint, ts->dns_policy.strategy);
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    addresscontextSetDestinationPinned(destination, false);
    return true;
}

void udpconnectorReleaseTargets(udpconnector_domain_resolver_lstate_t *prepared)
{
    for (uint32_t i = 0; i < prepared->count; ++i)
        addresscontextReset(&prepared->endpoints[i]);
    memoryFree(prepared->endpoints);
}

bool udpconnectorDomainResolverPrepare(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate)
{
    udpconnector_domain_resolver_lstate_t *prepared = user_lstate;
    if (! udpconnectorPrepareTargets(connector, l, prepared))
        return false;

    domainresolverPrepareEndpoints(resolver, l, prepared->endpoints, prepared->count);
    return true;
}

void udpconnectorDomainResolverUserStateDestroy(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate)
{
    discard resolver;
    discard connector;
    discard l;
    udpconnectorReleaseTargets(user_lstate);
}

static bool openTargets(udpconnector_lstate_t *ls, const udpconnector_domain_resolver_lstate_t *prepared)
{
    size_t size;
    if (! memoryTryComputeArraySize(prepared->count, sizeof(*ls->targets), &size))
    {
        LOGE("UdpConnector: target array size is not representable");
        return false;
    }
    ls->targets = memoryAllocate(size);

    // A failed family is excluded for this line, even with multiple
    // candidates. Preserve the order and weights of all surviving entries.
    bool tried_v4 = false;
    bool tried_v6 = false;
    for (uint32_t i = 0; i < prepared->count; ++i)
    {
        const address_context_t *endpoint = &prepared->endpoints[i];
        if (! domainresolverEndpointUsable(endpoint))
            continue;

        const int family = addresscontextGetSockAddrFamily(endpoint);
        if (family == AF_INET && ! tried_v4)
        {
            tried_v4 = true;
            ls->v4   = udpconnectorOpenSocket(ls, AF_INET);
        }
        else if (family == AF_INET6 && ! tried_v6)
        {
            tried_v6 = true;
            ls->v6   = udpconnectorOpenSocket(ls, AF_INET6);
        }
        if (udpconnectorSocket(ls, family) == NULL)
            continue;

        ls->total_weight += prepared->selectors ? prepared->selectors[i].weight : 1;
        ls->targets[ls->target_count++] = (udpconnector_target_t) {
            .addr              = addresscontextToSockAddr(endpoint),
            .cumulative_weight = ls->total_weight,
        };
    }
    return ls->target_count != 0;
}

void udpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l)))
    {
        LOGF("UdpConnector: worker packet line reached an L4-only node");
        abortProgramNow(1);
    }

    const udpconnector_tstate_t                 *ts = tunnelGetState(t);
    const udpconnector_domain_resolver_lstate_t *prepared =
        domainresolverTunnelGetUserLineState(ts->domain_resolver.instance, l);
    if (UNLIKELY(prepared == NULL || prepared->count == 0))
    {
        LOGF("UdpConnector: internal DomainResolver prepare state is missing");
        abortProgramNow(1);
    }

    udpconnector_lstate_t *ls = lineGetState(l, t);
    if (! udpconnectorLinestateInitialize(ls, t, l) || ! openTargets(ls, prepared))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    tunnelPrevDownstreamEst(t, l);
}
