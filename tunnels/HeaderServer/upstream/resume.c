#include "structure.h"

void headerserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    headerserver_lstate_t *ls = lineGetState(l, t);

    if (nextinitgateSignal(&ls->gate, false))
    {
        tunnelNextUpstreamResume(t, l);
    }
}
