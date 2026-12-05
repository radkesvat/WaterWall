#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    preconnectclient_spare_t *spare = ((preconnectclient_lstate_t *) lineGetState(l, t))->spare;

    spare->held_pause = false;
    if (spare->phase == kPreConnectClientSpareActive)
    {
        tunnelPrevDownStreamResume(t, spare->d);
    }
}
