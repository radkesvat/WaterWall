#include "structure.h"

void sniffrouterTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    const enum sniffrouter_route_e route  = ls->route_kind;
    tunnel_t                      *target = route == kSniffRouteTarget ? ls->selected_target : NULL;

    sniffrouterLinestateDestroy(l, ls);

    if (route == kSniffRouteTarget)
    {
        tunnelUpstreamFinish(target, l);
    }
    else if (route == kSniffRouteDefault)
    {
        tunnelNextUpstreamFinish(t, l);
    }
}
