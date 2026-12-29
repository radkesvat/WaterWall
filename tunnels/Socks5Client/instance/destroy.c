#include "internal.h"

#include "loggers/network_logger.h"

void socks5clientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(t != NULL);

    socks5client_tstate_t *ts = tunnelGetState(t);

    domainresolverDestroyChild(&ts->domain_resolver);
    socks5clientTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
