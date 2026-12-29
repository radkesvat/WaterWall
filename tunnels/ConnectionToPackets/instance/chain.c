#include "structure.h"

#include "DomainResolver/interface.h"

bool ctpTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    ctp_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, NULL);
}
