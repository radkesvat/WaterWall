#include "structure.h"

void domainresolverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->stream)
    {
        assert(ls->phase == kDomainResolverPhaseOpen);
        tunnelNextUpstreamPayload(t, l, buf);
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

    tunnelNextUpstreamPayload(t, l, buf);
}
