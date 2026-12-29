#include "internal.h"

#include "DomainResolver/interface.h"

bool httpproxyclientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    hpc_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, NULL);
}
