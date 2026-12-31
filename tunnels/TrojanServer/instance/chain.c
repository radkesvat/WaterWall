#include "internal.h"

#include "UserController/interface.h"

bool trojanserverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    trojanserver_tstate_t *ts = tunnelGetState(t);
    if (ts->user_controller.instance != NULL && ! usercontrollerDescribeOutput(graph, t, ts->user_controller.instance))
        return false;
    return ts->fallback_node == NULL ||
           topologyBranch(graph, t, kTunnelLayerSidePrev, ts->fallback_node->instance, &ts->fallback_tunnel);
}
