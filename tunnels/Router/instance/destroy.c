#include "structure.h"

static void routerDestroyInternalDomainResolver(router_tstate_t *ts)
{
    if (ts->domain_resolver_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->domain_resolver_tunnel);
        ts->domain_resolver_tunnel = NULL;
    }

    cJSON_Delete(ts->domain_resolver_settings);
    dnsPolicyDestroy(&ts->dns_policy);
    nodeClearChild(&ts->domain_resolver_node);
}

void routerTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard          context;
    router_tstate_t *ts = tunnelGetState(t);
    routerDestroyInternalDomainResolver(ts);
    routerGeoipClose(ts);
    routerGeositeClose(ts);
    routerRuleTableDestroy(ts);
    tunnelDestroy(t);
}
