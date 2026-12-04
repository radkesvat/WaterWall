#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kPreConnectServerPhaseOpening)
    {
        tunnelPrevDownStreamResume(t, l);
    }
}
