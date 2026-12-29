#include "structure.h"

void domainresolverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);

    domainresolverLinestateInitialize(t, ls);

    domainresolver_tstate_t *ts = tunnelGetState(t);
    const address_context_t *destination = lineGetDestinationAddressContext(l);
    const bool               flexible    = addresscontextGetTransportOffer(destination) == kAddressContextTransportBoth;
    if (ts->prepare != NULL && UNLIKELY(! ts->prepare(t, ts->prepare_owner, l, domainresolverGetUserLineState(ts, ls))))
    {
        domainresolverCloseLine(t, l);
        return;
    }

    /* A client prepare hook can select the logical protocol before DNS.
     * The next Init is still free to publish a different carrier. */
    const uint8_t offer = addresscontextGetTransportOffer(destination);
    if (! l->is_packet_line && flexible &&
        (offer == kAddressContextTransportTcp || offer == kAddressContextTransportUdp))
        lineResolveInputTransport(t, l, offer);

    /* A paused UDP source drops fresh arrivals. Keep the first
     * datagram before pausing even on a flexible offer. */
    ls->stream = offer == kAddressContextTransportTcp && ! l->is_packet_line;
    if (! ls->stream)
    {
        bufferqueueInitEmpty(&ls->pending);
        bufferbudgetInit(&ls->pending_budget,
                         (buffer_budget_cost_t) {kDomainResolverMaxPendingBytes, kDomainResolverMaxPendingBytes});
        bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);
    }

    domainresolverStart(t, l, ls);
}
