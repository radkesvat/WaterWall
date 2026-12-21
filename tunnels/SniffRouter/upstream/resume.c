#include "structure.h"

void sniffrouterTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    ls->input.pending_pause = false;
    if (ls->route_kind == kSniffRouteTarget)
    {
        tunnelUpstreamResume(ls->selected_target, l);
    }
    else if (ls->route_kind == kSniffRouteDefault)
    {
        tunnelNextUpstreamResume(t, l);
    }
}
