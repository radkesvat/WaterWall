#include "structure.h"

void headerserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    headerserver_lstate_t *ls = lineGetState(l, t);

    if (nextinitgateSignal(&ls->gate, true))
    {
        tunnelNextUpStreamPause(t, l);
    }
}
