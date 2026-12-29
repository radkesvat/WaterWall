#include "internal.h"

#include "DomainResolver/interface.h"

bool trojanclientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    trojanclient_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, t);
}
