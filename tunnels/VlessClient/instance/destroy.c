#include "internal.h"

#include "loggers/network_logger.h"

void vlessclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(t != NULL);

    vlessclient_tstate_t *ts = tunnelGetState(t);

    domainresolverDestroyChild(&ts->domain_resolver);
    vlessclientTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
