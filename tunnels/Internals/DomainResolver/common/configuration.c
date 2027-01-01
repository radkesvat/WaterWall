#include "structure.h"

#include "loggers/network_logger.h"

static bool domainresolverCreateDirectConnector(tunnel_t *t)
{
    domainresolver_tstate_t *ts                 = tunnelGetState(t);
    node_t                   connector_template = nodelibraryLoadByTypeName("TcpUdpConnector");
    if (connector_template.createHandle == NULL)
    {
        LOGF("DomainResolver: direct mode requires the TcpUdpConnector node in this build");
        return false;
    }

    // Registry metadata is borrowed; private child metadata has owner lifetime.
    connector_template.type = stringDuplicate(connector_template.type);

    // Fresh settings keep the connector's resolver in native mode and prevent recursion.
    cJSON *settings = cJSON_CreateObject();
    cJSON_AddStringToObject(settings, "address", "dest_context->address");
    cJSON_AddStringToObject(settings, "port", "dest_context->port");
    nodeConfigureChild(&ts->dns_connector_node, connector_template, t->node, ".dns-connector", settings);
    return nodemanagerCreateTunnelInstance(&ts->dns_connector_node);
}

bool domainresolverConfigureTransport(tunnel_t *t, const cJSON *settings)
{
    domainresolver_tstate_t    *ts = tunnelGetState(t);
    dns_policy_t                policy;
    const dns_policy_defaults_t defaults = {
        .resolve       = true,
        .strategy      = GSTATE.domain_strategy,
        .core_strategy = GSTATE.domain_strategy,
    };
    if (! dnsPolicyParseFlat(&policy, settings, &defaults, "DomainResolver->settings"))
        return false;
    ts->resolve     = policy.resolve;
    ts->strategy    = policy.strategy;
    ts->mode        = (domainresolver_mode_t) policy.mode;
    ts->dns_servers = policy.servers_csv;
    ts->dns_next    = policy.dns_next;
    if (ts->dns_next != NULL && t->node->name != NULL && strcmp(ts->dns_next, t->node->name) == 0)
    {
        LOGF("DomainResolver: dns-next must not refer to the resolver itself");
        return false;
    }
    if (! ts->resolve || ts->mode == kDomainResolverModeNative)
        return true;
    ts->dns_options = GSTATE.dns_options;
    if (! ts->dns_options.defaults_initialized)
        asyncdnsOptionsSetDefaults(&ts->dns_options);
    if (ts->dns_options.socket_send_buffer_size_set || ts->dns_options.socket_receive_buffer_size_set ||
        ts->dns_options.sortlist != NULL || ts->dns_options.resolvconf_path != NULL)
    {
        LOGF("DomainResolver: line DNS modes do not support core DNS socket-buffer-size, sortlist, or resolvconf-path "
             "options");
        return false;
    }
    ts->dns_options.servers_csv = ts->dns_servers;
    if (ts->mode == kDomainResolverModeDirect && ! domainresolverCreateDirectConnector(t))
        return false;
    // A standalone resolver can name its ordinary next explicitly. Embedded
    // resolvers have no configured next, so a named branch always has its own head.
    const bool needs_head =
        ts->mode == kDomainResolverModeDirect ||
        (ts->dns_next != NULL && (t->node->next == NULL || strcmp(ts->dns_next, t->node->next) != 0));
    if (needs_head && ! domainresolverCreateDnsHead(t))
        return false;
    ts->dns_workers_count = getWorkersCount();
    ts->dns_workers       = memoryCalloc(ts->dns_workers_count, sizeof(*ts->dns_workers));
    ts->dns_worker_closed = memoryCalloc(ts->dns_workers_count, sizeof(*ts->dns_worker_closed));
    return true;
}
