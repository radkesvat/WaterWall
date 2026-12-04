#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase != kPreConnectServerPhaseOpening)
    {
        return;
    }
    tunnelPrevDownStreamEst(t, l);
}
