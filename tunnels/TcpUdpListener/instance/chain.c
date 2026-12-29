#include "structure.h"

bool tcpudplistenerTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    tcpudplistener_tstate_t *ts = tunnelGetState(t);
    return topologyInput(graph, ts->tcp_listener, t) && topologyInput(graph, ts->udp_listener, t);
}
