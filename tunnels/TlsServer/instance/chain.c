#include "structure.h"

bool tlsserverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);
    return topologyBranch(graph, t, kTunnelLayerSidePrev, ts->fallback_node->instance, &ts->fallback_tunnel);
}
