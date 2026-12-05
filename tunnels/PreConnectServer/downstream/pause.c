#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kPreConnectServerPhaseOpening)
    {
        tunnelPrevDownStreamPause(t, l);
    }
}
