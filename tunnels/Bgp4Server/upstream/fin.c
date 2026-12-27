#include "structure.h"

void bgp4serverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    bgp4server_lstate_t *ls = lineGetState(l, t);
    if (spliceframereaderFrameActive(&ls->input) || spliceframereaderLength(&ls->input))
        tunnelFailLine(t, l);
}
