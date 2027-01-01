#include "structure.h"

#include "loggers/network_logger.h"

static bool tcpudpconnectorCreateChildTunnels(tunnel_t *t, node_t *node)
{
    tcpudpconnector_tstate_t *ts = tunnelGetState(t);

    nodeConfigureChild(&ts->tcp_node, nodeTcpConnectorGet(), node, ".tcp-connector", ts->child_settings);
    if (! nodemanagerCreateTunnelInstance(&ts->tcp_node))
    {
        LOGF("TcpUdpConnector: failed to create internal TcpConnector");
        return false;
    }

    nodeConfigureChild(&ts->udp_node, nodeUdpConnectorGet(), node, ".udp-connector", ts->child_settings);
    if (! nodemanagerCreateTunnelInstance(&ts->udp_node))
    {
        LOGF("TcpUdpConnector: failed to create internal UdpConnector");
        return false;
    }

    // A pre-opened TCP stream selects this branch, including its private resolver.
    t->startup = ts->tcp_node.instance->startup;
    tcpconnectorTunnelSetDnsProvider(ts->tcp_node.instance, ts->resolver_node.instance);
    udpconnectorTunnelSetDnsProvider(ts->udp_node.instance, ts->resolver_node.instance);
    return true;
}

static bool tcpudpconnectorCreateDnsProvider(tunnel_t *t, node_t *node)
{
    tcpudpconnector_tstate_t   *ts       = tunnelGetState(t);
    const dns_policy_defaults_t defaults = {
        .resolve          = true,
        .strategy         = GSTATE.domain_strategy,
        .core_strategy    = GSTATE.domain_strategy,
        .require_dns_next = true,
    };
    dns_policy_t policy;
    if (! dnsPolicyParseSettings(&policy, node->node_settings_json, &defaults, "TcpUdpConnector->settings"))
        return false;

    nodeConfigureChild(
        &ts->resolver_node, nodeDomainResolverGet(), node, ".dns-provider", dnsPolicyCreateResolverSettings(&policy));
    ts->resolver_node.flags |= kNodeFlagNoChain;
    ts->resolver_node.layer_group           = kNodeLayer4;
    ts->resolver_node.layer_group_prev_node = kNodeLayerNone;
    ts->resolver_node.layer_group_next_node = kNodeLayerNone;

    /* Private children retain their own preparation storage but borrow this
     * provider. Construct them with transport-free settings to avoid creating
     * duplicate explicit branches or direct-mode connector trees. */
    ts->child_settings = cJSON_Duplicate(node->node_settings_json, true);
    cJSON_DeleteItemFromObjectCaseSensitive(ts->child_settings, "dns-behaviour");
    cJSON *child_policy = cJSON_AddObjectToObject(ts->child_settings, "dns-behaviour");
    cJSON_AddBoolToObject(child_policy, "resolve", policy.resolve);
    if (policy.resolve)
        cJSON_AddStringToObject(child_policy, "strategy", dnsPolicyStrategyName(policy.strategy));
    dnsPolicyDestroy(&policy);
    return nodemanagerCreateTunnelInstance(&ts->resolver_node);
}

tunnel_t *tcpudpconnectorTunnelCreate(node_t *node)
{
    if (nodeHasNext(node))
    {
        LOGF("TcpUdpConnector: this node is a chain end and must not have a next node");
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(node->node_settings_json))
    {
        LOGF("JSON Error: TcpUdpConnector->settings (object field) : The object was empty or invalid");
        return NULL;
    }

    tunnel_t *t = tunnelCreate(node, kTunnelStateSize, kLineStateSize);
    if (! t)
        return NULL;

    t->fnInitU    = tcpudpconnectorTunnelUpstreamInit;
    t->onDescribe = tcpudpconnectorTunnelDescribe;
    t->onDestroy  = tcpudpconnectorTunnelDestroy;

    if (! tcpudpconnectorCreateDnsProvider(t, node) || ! tcpudpconnectorCreateChildTunnels(t, node))
    {
        tcpudpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
