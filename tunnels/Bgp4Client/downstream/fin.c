#include "structure.h"

void bgp4clientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    bgp4client_lstate_t *ls = lineGetState(l, t);
    if (ls->remaining != 0 || tunnelInputHasItem(t, l, false))
        tunnelFailLine(t, l);
}
