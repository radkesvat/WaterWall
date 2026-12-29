#include "structure.h"

bool sniffrouterTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    sniffrouter_tstate_t *ts = tunnelGetState(t);
    for (uint32_t i = 0; i < ts->routes_count; ++i)
    {
        sniffrouter_route_t *route = &ts->routes[i];
        if (! topologyBranch(graph, t, kTunnelLayerSideNext, route->node->instance, &route->tunnel))
            return false;
    }
    return true;
}
