#include "structure.h"

void domainresolverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);

    domainresolverLinestateInitialize(t, ls);

    domainresolver_tstate_t *ts = tunnelGetState(t);
    if (ts->prepare != NULL && UNLIKELY(! ts->prepare(t, ts->prepare_owner, l, domainresolverGetUserLineState(ts, ls))))
    {
        domainresolverCloseLine(t, l);
        return;
    }

    /* A paused UDP source drops fresh arrivals. Keep the first
     * datagram before pausing even on a flexible offer. */
    ls->stream = addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp &&
                 ! l->is_packet_line;
    if (! ls->stream)
    {
        bufferqueueInitEmpty(&ls->pending);
        bufferbudgetInit(&ls->pending_budget,
                         (buffer_budget_cost_t) {kDomainResolverMaxPendingBytes, kDomainResolverMaxPendingBytes});
        bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);
    }

    domainresolverStart(t, l, ls);
}
