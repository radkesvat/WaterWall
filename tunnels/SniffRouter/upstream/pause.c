#include "structure.h"

void sniffrouterTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    if (ls->route_kind == kSniffRouteUndecided)
    {
        ls->pending_pause = true;
        return;
    }

    // Init reentry can already notify the selected branch; discard stale replay first.
    ls->pending_pause = false;
    if (ls->route_kind == kSniffRouteTarget)
    {
        tunnelUpStreamPause(ls->selected_target, l);
    }
    else
    {
        assert(ls->route_kind == kSniffRouteDefault);
        tunnelNextUpStreamPause(t, l);
    }
}
