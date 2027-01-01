#include "structure.h"

bool realityclientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    realityclient_tstate_t *ts = tunnelGetState(t);
    return topologyAfter(graph, t, ts->tls_node.instance);
}
