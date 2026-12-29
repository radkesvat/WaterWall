#include "internal.h"

#include "DomainResolver/interface.h"

bool socks5clientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    socks5client_tstate_t *ts = tunnelGetState(t);
    return domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, t);
}
