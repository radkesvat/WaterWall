#include "DomainResolver/interface.h"
#include "internal.h"

void httpproxyclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    hpc_tstate_t *ts = tunnelGetState(t);
    domainresolverDestroyChild(&ts->domain_resolver);
    dnsPolicyDestroy(&ts->dns_policy);
    memoryFree(ts->target);
    memoryFree(ts->path);
    if (ts->headers)
    {
        memoryZero(ts->headers, stringLength(ts->headers));
        memoryFree(ts->headers);
    }
    memoryZero(ts->authorization, sizeof(ts->authorization));
    tunnelDestroy(t);
}
