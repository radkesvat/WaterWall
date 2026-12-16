#include "structure.h"

void domainresolverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    assert(ls->phase != kDomainResolverPhaseClosing);
    bool finish_next = ls->phase == kDomainResolverPhaseOpen;

    if (finish_next && ! ls->init_dispatching && ls->drain_on_finish)
    {
        /* A borrowed line cannot carry this backlog past the source Finish.
         * Retire the source before handing off the existing FIFO. */
        ls->phase = kDomainResolverPhaseClosing;
        while (bufferqueueGetEntryCount(&ls->pending) != 0)
        {
            tunnelNextUpStreamPayload(t, l, bufferqueuePopFront(&ls->pending));
            /* A write can retire the receiving socket inline. */
            if (! l->is_packet_line && ! lineTunnelIsAttached(l, t->next))
            {
                finish_next = false;
                break;
            }
        }
    }
    domainresolverLinestateDestroy(t, l);
    if (finish_next)
        tunnelNextUpStreamFinish(t, l);
}
