#include "structure.h"

void headerserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    headerserver_lstate_t *ls = lineGetState(l, t);

    if (nextinitgateSignal(&ls->gate, true))
    {
        tunnelNextUpstreamPause(t, l);
    }
}
