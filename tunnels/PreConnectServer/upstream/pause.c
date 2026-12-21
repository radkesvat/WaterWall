#include "structure.h"

void preconnectserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (nextinitgateSignal(&ls->gate, true))
    {
        tunnelNextUpstreamPause(t, l);
    }
}
