#include "structure.h"

void softiplimiterTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    if (nextinitgateSignal(&ls->gate, true))
    {
        tunnelNextUpstreamPause(t, l);
    }
}
