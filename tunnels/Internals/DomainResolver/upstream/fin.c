#include "structure.h"

void domainresolverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    assert(ls->phase != kDomainResolverPhaseClosing);
    const bool finish_next = ls->phase == kDomainResolverPhaseOpen;

    if (finish_next && ! ls->init_dispatching && ls->drain_on_finish)
    {
        /* A borrowed stream cannot carry this backlog past source Finish.
         * The dispatcher disposes of a handoff to a retired receiver. */
        ls->phase = kDomainResolverPhaseClosing;
        while (bufferqueueGetEntryCount(&ls->pending) != 0)
            tunnelNextUpStreamPayload(t, l, bufferqueuePopFront(&ls->pending));
    }
    domainresolverLinestateDestroy(t, l);
    if (finish_next)
        tunnelNextUpStreamFinish(t, l);
}
