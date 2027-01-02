#include "structure.h"

void preconnectclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (spare == NULL)
        return;

    if (spare->application)
        tunnelPrevDownstreamEst(t, spare->application);
    else if (! preconnectclientSpareReady(spare))
        preconnectclientMarkReady(spare);
}
