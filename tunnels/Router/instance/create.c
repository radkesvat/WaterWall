#include "structure.h"

#include "DomainResolver/interface.h"

#include "loggers/network_logger.h"

static bool routerLoadResolveDomains(router_tstate_t *ts, const cJSON *settings)
{
    const dns_policy_defaults_t defaults = {
        .resolve       = false,
        .strategy      = GSTATE.domain_strategy,
        .core_strategy = GSTATE.domain_strategy,
    };
    return dnsPolicyParseSettings(&ts->dns_policy, settings, &defaults, "Router->settings->dns-behaviour");
}

static bool routerCreateInternalDomainResolver(tunnel_t *t, node_t *node)
{
    router_tstate_t *ts = tunnelGetState(t);

    if (! ts->dns_policy.resolve)
    {
        return true;
    }

    if (! domainresolverCreateChild(&ts->domain_resolver, node, &ts->dns_policy))
        return false;

    domainresolverTunnelAllowMissingDestination(ts->domain_resolver.instance, true);
    return true;
}

tunnel_t *routerTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(router_tstate_t), sizeof(router_lstate_t));
    if (t == NULL)
    {
        return NULL;
    }

    t->fnInitU    = &routerTunnelUpstreamInit;
    t->onLineCleanup = routerCleanup;
    t->fnPayloadU    = &routerTunnelUpstreamPayload;
    t->onDescribe    = &routerTunnelDescribe;
    t->onDestroy  = &routerTunnelDestroy;

    if (! nodeHasNext(node))
    {
        LOGF("Router: must have a \"next\" fallback node (the default route)");
        goto fail;
    }

    const cJSON *settings = node->node_settings_json;
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: Router->settings (object field) : expected an object");
        goto fail;
    }

    router_tstate_t *ts = tunnelGetState(t);
    if (! routerLoadResolveDomains(ts, settings) || ! routerCreateInternalDomainResolver(t, node))
        goto fail;
    if (! routerLoadSniffing(ts, settings) || ! routerRuleTableLoad(ts, node, settings))
        goto fail;

    if (ts->needs_http_upgrade_attribute && (ts->sniffing_modes & kRouterSniffHttp1) == 0)
    {
        LOGW("Router: attribute \"http_upgrade_present\" requires root sniffing mode \"http1\" to match");
    }

    if (! routerGeositeOpenIfNeeded(ts, settings) || ! routerGeoipOpenIfNeeded(ts, settings))
        goto fail;

    if (ts->rules_count == 0)
    {
        LOGW("Router: no routing rules configured; all connections use the default \"next\" route");
    }

    if (ts->sniffing_modes || ts->needed_protocols || ts->needs_http_upgrade_attribute)
        t->required_input_upstream = kRouterInputMaxPrefix;
    t->startup.needs = kStartupApplication;
    return t;

fail:
    routerTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
