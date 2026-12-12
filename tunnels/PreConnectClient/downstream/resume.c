#include "structure.h"

void preconnectclientTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;

    spare->pending_pause = false;
    if (spare->phase == kPreConnectClientSpareActive)
    {
        tunnelPrevDownStreamResume(t, spare->application);
    }
}
