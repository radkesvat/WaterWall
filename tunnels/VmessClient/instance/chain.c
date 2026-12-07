#include "internal.h"

#include "DomainResolver/interface.h"

void vmessclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    vmessclient_tstate_t *ts = tunnelGetState(t);
    domainresolverTunnelChainOwner(t, chain, ts->domain_resolver_tunnel, t);
}
