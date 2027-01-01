#include "structure.h"

bool tlsclientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    tlsclient_tstate_t *ts = tunnelGetState(t);
    return topologyAfter(graph, t, ts->fragment_node.instance);
}
