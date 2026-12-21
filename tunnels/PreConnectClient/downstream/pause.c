#include "structure.h"

void preconnectclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (spare == NULL)
        return;

    if (spare->phase != kPreConnectClientSpareActive)
    {
        spare->pending_pause = true;
        return;
    }
    spare->pending_pause = false;
    tunnelPrevDownstreamPause(t, spare->application);
}
