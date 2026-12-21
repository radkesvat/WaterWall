#include "structure.h"

void domainresolverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->stream)
    {
        assert(ls->phase == kDomainResolverPhaseOpen);
        tunnelNextUpStreamPayload(t, l, buf);
        return;
    }

    /* In-flight input can arrive while the empty FIFO still awaits Pause. */
    if (ls->phase == kDomainResolverPhaseResolving || ls->init_dispatching || ls->draining || ls->pending_source_hold)
    {
        domainresolverQueuePayload(t, l, ls, buf);
        return;
    }

    if (ls->phase != kDomainResolverPhaseOpen)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    tunnelNextUpStreamPayload(t, l, buf);
}
