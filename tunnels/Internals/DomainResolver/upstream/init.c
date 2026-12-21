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

    /* A UDP source drops fresh arrivals after Pause. Keep the first
     * datagram and its route before pausing even on a flexible offer. */
    ls->stream = addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp &&
                 ! l->is_packet_line;
    if (! ls->stream)
    {
        bufferqueueInitEmpty(&ls->pending);
        bufferbudgetInit(&ls->pending_budget,
                         (buffer_budget_cost_t) {kDomainResolverMaxPendingBytes, kDomainResolverMaxPendingBytes});
        bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);
    }

    bool resolving = false;
    if (UNLIKELY(! domainresolverStartResolveIfNeeded(t, l, ls, &resolving)))
    {
        domainresolverCloseLine(t, l);
        return;
    }

    if (resolving)
    {
        return;
    }

    domainresolverOpenPath(t, l, false);
}
