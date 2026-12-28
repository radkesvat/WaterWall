#include "structure.h"

void bgp4serverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    bgp4server_lstate_t *ls = lineGetState(l, t);
    if (ls->remaining != 0 || tunnelInputHasItem(t, l, true))
        tunnelFailLine(t, l);
}
