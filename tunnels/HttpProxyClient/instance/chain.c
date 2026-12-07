#include "internal.h"

#include "DomainResolver/interface.h"

void httpproxyclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    hpc_tstate_t *ts = tunnelGetState(t);
    domainresolverTunnelChainOwner(t, chain, ts->domain_resolver_tunnel, NULL);
}
