#include "structure.h"

void softiplimiterTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    if (nextinitgateSignal(&ls->gate, false))
    {
        tunnelNextUpstreamResume(t, l);
    }
}
