#include "structure.h"

bool udpconnectorTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    udpconnector_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, NULL);
}
