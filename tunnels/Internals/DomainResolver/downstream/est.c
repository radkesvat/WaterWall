#include "structure.h"

void domainresolverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);

    if (ls->dns_transport != NULL)
    {
        domainresolverTransportEst(t, l);
        return;
    }

    if (ls->phase != kDomainResolverPhaseOpen)
    {
        return;
    }

    tunnelPrevDownstreamEst(t, l);
}
