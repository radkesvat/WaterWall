#include "structure.h"

void sniffrouterTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    if (ls->route_kind == kSniffRouteUndecided)
    {
        ls->input.pending_pause = true;
        return;
    }

    if (ls->route_kind == kSniffRouteTarget)
    {
        tunnelUpstreamPause(ls->selected_target, l);
    }
    else
    {
        assert(ls->route_kind == kSniffRouteDefault);
        tunnelNextUpstreamPause(t, l);
    }
}
