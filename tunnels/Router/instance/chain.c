#include "structure.h"

#include "DomainResolver/interface.h"

bool routerTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    router_tstate_t *ts = tunnelGetState(t);
    if (ts->domain_resolver.instance != NULL &&
        ! domainresolverDescribeEmbedded(graph, ts->domain_resolver.instance, t, t))
        return false;

    for (uint32_t i = 0; i < ts->rules_count; ++i)
    {
        router_rule_t *rule = &ts->rules[i];
        if (! topologyBranch(graph, t, kTunnelLayerSideNext, rule->target_node->instance, &rule->target_tunnel))
            return false;
    }
    return true;
}
