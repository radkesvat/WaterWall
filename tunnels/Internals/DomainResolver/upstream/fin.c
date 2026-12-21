#include "structure.h"

void domainresolverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls          = lineGetState(l, t);
    const bool               finish_next = ls->phase == kDomainResolverPhaseOpen;
    domainresolverLinestateDestroy(t, l);
    if (finish_next)
        tunnelNextUpStreamFinish(t, l);
}
