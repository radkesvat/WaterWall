#include "structure.h"

bool tcpudpconnectorTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    tcpudpconnector_tstate_t *ts = tunnelGetState(t);
    // Only the two prepared connector entries carry application traffic.
    return topologyBranch(graph, t, kTunnelLayerSidePrev, ts->tcp_connector, &ts->tcp_entry) &&
           topologyBranch(graph, t, kTunnelLayerSidePrev, ts->udp_connector, &ts->udp_entry) &&
           domainresolverDescribeEmbedded(graph, ts->resolver, t, NULL);
}
