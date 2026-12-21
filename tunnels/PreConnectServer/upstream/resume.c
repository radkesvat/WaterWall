#include "structure.h"

void preconnectserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (nextinitgateSignal(&ls->gate, false))
    {
        tunnelNextUpstreamResume(t, l);
    }
}
