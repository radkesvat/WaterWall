#include "internal.h"

#include "UserController/interface.h"
#include "loggers/network_logger.h"

bool httpproxyserverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    hps_tstate_t *ts = tunnelGetState(t);
    if (ts->controller != NULL && ! usercontrollerDescribeOutput(graph, t, ts->controller))
        return false;
    if (ts->fallback_node == NULL)
        return true;
    if (ts->fallback_node->instance == topologyNext(graph, t))
    {
        LOGF("HttpProxyServer: fallback requires a distinct outbound node");
        return false;
    }
    return topologyBranch(graph, t, kTunnelLayerSidePrev, ts->fallback_node->instance, &ts->fallback);
}
