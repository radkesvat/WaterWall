#include "internal.h"

#include "DomainResolver/interface.h"

void vlessclientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    vlessclient_tstate_t *ts = tunnelGetState(t);
    domainresolverTunnelChainOwner(t, chain, ts->domain_resolver_tunnel, t);
}
