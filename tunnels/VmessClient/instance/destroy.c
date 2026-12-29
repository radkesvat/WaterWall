#include "internal.h"

#include "loggers/network_logger.h"

void vmessclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(t != NULL);

    vmessclient_tstate_t *ts = tunnelGetState(t);

    if (atomicLoadU64Relaxed(&ts->stats.active_applications) != 0 ||
        atomicLoadU64Relaxed(&ts->stats.active_carriers) != 0)
    {
        LOGF("VmessClient: lines remain active during instance destruction");
        abortProgramNow(1);
    }
    nodeApiUnregister(t);
    domainresolverDestroyChild(&ts->domain_resolver);
    vmessclientTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
