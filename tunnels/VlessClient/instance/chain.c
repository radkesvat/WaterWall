#include "internal.h"

#include "DomainResolver/interface.h"

bool vlessclientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    vlessclient_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, t);
}
