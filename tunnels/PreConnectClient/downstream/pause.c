#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    preconnectclient_spare_t *spare = ((preconnectclient_lstate_t *) lineGetState(l, t))->spare;

    if (spare->phase != kPreConnectClientSpareActive)
    {
        spare->held_pause = true;
        return;
    }
    spare->held_pause = false;
    tunnelPrevDownStreamPause(t, spare->d);
}
