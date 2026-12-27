#include "structure.h"

bool halfduplexserverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    halfduplexserver_tstate_t *ts = tunnelGetState(t);
    if (ts->pair_node == NULL)
        return true;

    // The primary owns the service path. Each inlet keeps its own wrapper and return path.
    tunnel_t *primary = ts->pair_node->instance;
    ts->owner         = pipetunnelGetChild(primary);
    return topologyDependency(graph, t, primary) &&
           topologyRelate(graph, t, kTunnelLayerSidePrev, ts->owner, kTunnelLayerSidePrev, kTunnelLayerRelationSame);
}
