#include "DomainResolver/interface.h"
#include "structure.h"

void routerTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard          context;
    router_tstate_t *ts = tunnelGetState(t);
    domainresolverDestroyChild(&ts->domain_resolver);
    dnsPolicyDestroy(&ts->dns_policy);
    routerGeoipClose(ts);
    routerGeositeClose(ts);
    routerRuleTableDestroy(ts);
    tunnelDestroy(t);
}
