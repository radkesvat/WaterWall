#include "internal.h"

#include "loggers/network_logger.h"

void trojanclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(t != NULL);

    trojanclient_tstate_t *ts = tunnelGetState(t);

    domainresolverDestroyChild(&ts->domain_resolver);
    trojanclientTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
