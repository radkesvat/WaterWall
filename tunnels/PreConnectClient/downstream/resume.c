#include "structure.h"

void preconnectclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (spare == NULL)
        return;

    spare->pending_pause = false;
    if (spare->phase == kPreConnectClientSpareActive)
    {
        tunnelPrevDownstreamResume(t, spare->application);
    }
}
