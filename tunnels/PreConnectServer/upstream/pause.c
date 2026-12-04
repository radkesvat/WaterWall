#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kPreConnectServerPhaseNone)
    {
        return;
    }
    if (nextinitgateSignal(&ls->gate, true))
    {
        tunnelNextUpStreamPause(t, l);
    }
}
