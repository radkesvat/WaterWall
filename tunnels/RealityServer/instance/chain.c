#include "structure.h"

#include "loggers/network_logger.h"

bool realityserverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    realityserver_tstate_t *ts          = tunnelGetState(t);
    tunnel_t               *destination = ts->destination_node->instance;
    if (destination == t || destination == topologyNext(graph, t))
    {
        LOGF("RealityServer: destination node must differ from RealityServer and its authorized next node");
        return false;
    }
    return topologyBranch(graph, t, kTunnelLayerSidePrev, destination, &ts->destination_tunnel);
}
