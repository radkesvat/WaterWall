#include "structure.h"

void sniffrouterTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    ls->input.pending_pause = false;
    if (ls->route_kind == kSniffRouteTarget)
    {
        tunnelUpStreamResume(ls->selected_target, l);
    }
    else if (ls->route_kind == kSniffRouteDefault)
    {
        tunnelNextUpStreamResume(t, l);
    }
}
