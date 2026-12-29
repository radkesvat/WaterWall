#include "structure.h"

bool tcpconnectorTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    tcpconnector_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, NULL);
}
