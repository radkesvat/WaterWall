#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kPreConnectServerPhaseNone)
    {
        return;
    }
    if (nextinitgateSignal(&ls->gate, false))
    {
        tunnelNextUpStreamResume(t, l);
    }
}
