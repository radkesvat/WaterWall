#include "internal.h"

#include "DomainResolver/interface.h"

void socks5clientTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    socks5client_tstate_t *ts = tunnelGetState(t);
    domainresolverTunnelChainOwner(t, chain, ts->domain_resolver_tunnel, t);
}
