/* Real TCP adapter and combined-node constructors. SocketManager receives registrations without binding ports. */
#include "TcpConnector/structure.h"

#define kTunnelStateSize kTcpListenerTunnelStateSize
#define kLineStateSize   kTcpListenerLineStateSize
#include "TcpListener/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize

#define kTunnelStateSize kTcpUdpConnectorTunnelStateSize
#define kLineStateSize   kTcpUdpConnectorLineStateSize
#include "TcpUdpConnector/interface.h"
#include "TcpUdpConnector/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize

#define kTunnelStateSize kTcpUdpListenerTunnelStateSize
#define kLineStateSize   kTcpUdpListenerLineStateSize
#include "TcpUdpListener/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize

#include "fixtures/failure/tunnel_line_failure_harness.h"

static tunnel_t *constructSetting(node_t *node, const char *name, const char *next, const char *settings,
                                  const char *setting_name, const char *value)
{
    node->name               = (char *) name;
    node->next               = (char *) next;
    node->node_settings_json = cJSON_Parse(settings);
    twfRequire(node->node_settings_json != NULL, "invalid TCP settings fixture");
    if (value != NULL)
    {
        cJSON *item = cJSON_Parse(value);
        twfRequire(item != NULL && cJSON_AddItemToObject(node->node_settings_json, setting_name, item),
                   "failed to add TCP setting to fixture");
    }

    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    const bool                created = nodemanagerCreateTunnelInstance(node);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    twfRequire(created == (node->instance != NULL), "constructor result disagrees with the node instance");
    twfRequire(! created || wwStartupSucceeded(result), "constructed node reported startup failure");
    return node->instance;
}

static tunnel_t *construct(node_t *node, const char *name, const char *next, const char *settings, const char *value)
{
    return constructSetting(node, name, next, settings, "linger-on-normal-close", value);
}

static void destroy(node_t *node)
{
    if (node->instance != NULL)
        node->instance->onDestroy(node->instance, wwLifecycleStartupRollback());
    cJSON_Delete(node->node_settings_json);
    memoryFree(node->type);
}

static void runSettingsCase(const char *value, bool accepted, bool linger_enabled)
{
    twfSetCase(value != NULL ? value : "omitted linger-on-normal-close defaults to true");
    twfRequire(socketmanagerCreate() != NULL, "failed to create constructor fixture SocketManager");
    node_t      listener_node      = nodeTcpListenerGet();
    node_t      connector_node     = nodeTcpConnectorGet();
    node_t      udp_listener_node  = nodeTcpUdpListenerGet();
    node_t      udp_connector_node = nodeTcpUdpConnectorGet();
    const char *socket_settings    = "{\"address\":\"127.0.0.1\",\"port\":8000}";
    const char *destinations       = "{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":8000,\"weight\":2},"
                                     "{\"address\":\"127.0.0.1\",\"port\":8001,\"weight\":1}]}";

    tunnel_t *listener      = construct(&listener_node, "listener", "connector", socket_settings, value);
    tunnel_t *connector     = construct(&connector_node, "connector", NULL, destinations, value);
    tunnel_t *udp_listener  = construct(&udp_listener_node, "combined-listener", "connector", socket_settings, value);
    tunnel_t *udp_connector = construct(&udp_connector_node, "combined-connector", NULL, socket_settings, value);
    twfRequire((listener != NULL) == accepted, "TcpListener accepted an invalid value or rejected a valid one");
    twfRequire((connector != NULL) == accepted, "TcpConnector accepted an invalid value or rejected a valid one");
    twfRequire((udp_listener != NULL) == accepted, "TcpUdpListener did not preserve its TCP child's validation");
    twfRequire((udp_connector != NULL) == accepted, "TcpUdpConnector did not preserve its TCP child's validation");

    if (accepted)
    {
        const tcplistener_tstate_t  *listener_state  = tunnelGetState(listener);
        const tcpconnector_tstate_t *connector_state = tunnelGetState(connector);
        twfRequire(listener_state->linger_on_normal_close == linger_enabled, "listener lost its linger setting");
        twfRequire(connector_state->destinations_count == 2 &&
                       connector_state->linger_on_normal_close == linger_enabled,
                   "connector lost its node-wide linger setting with multiple destinations");

        const tcpudplistener_tstate_t  *udp_listener_state  = tunnelGetState(udp_listener);
        const tcpudpconnector_tstate_t *udp_connector_state = tunnelGetState(udp_connector);
        twfRequire(udp_listener_state->tcp_node.instance != NULL && udp_listener_state->udp_node.instance != NULL &&
                       udp_connector_state->tcp_node.instance != NULL && udp_connector_state->udp_node.instance != NULL,
                   "combined constructor did not create both transport legs");

        const tcplistener_tstate_t  *listener_child  = tunnelGetState(udp_listener_state->tcp_node.instance);
        const tcpconnector_tstate_t *connector_child = tunnelGetState(udp_connector_state->tcp_node.instance);
        twfRequire(listener_child->linger_on_normal_close == linger_enabled,
                   "combined listener TCP leg lost its setting");
        twfRequire(connector_child->linger_on_normal_close == linger_enabled,
                   "combined connector TCP leg lost its setting");
    }

    socketmanagerDestroy();
    destroy(&udp_connector_node);
    destroy(&udp_listener_node);
    destroy(&connector_node);
    destroy(&listener_node);
}

static void runListenerNoDelaySettingsCase(const char *value, bool expected)
{
    twfSetCase(value != NULL ? value : "omitted nodelay defaults to true");
    twfRequire(socketmanagerCreate() != NULL, "failed to create nodelay fixture SocketManager");
    node_t      listener_node          = nodeTcpListenerGet();
    node_t      combined_listener_node = nodeTcpUdpListenerGet();
    const char *settings               = "{\"address\":\"127.0.0.1\",\"port\":8000}";
    tunnel_t   *listener = constructSetting(&listener_node, "listener", "connector", settings, "nodelay", value);
    tunnel_t   *combined_listener =
        constructSetting(&combined_listener_node, "combined-listener", "connector", settings, "nodelay", value);
    twfRequire(listener != NULL && combined_listener != NULL, "failed to construct nodelay fixtures");

    const tcplistener_tstate_t    *listener_state = tunnelGetState(listener);
    const tcpudplistener_tstate_t *combined_state = tunnelGetState(combined_listener);
    twfRequire(combined_state->tcp_node.instance != NULL, "combined listener did not create its TCP child");
    const tcplistener_tstate_t *child_state = tunnelGetState(combined_state->tcp_node.instance);
    twfRequire(listener_state->option_tcp_no_delay == expected, "TcpListener did not apply expected nodelay setting");
    twfRequire(child_state->option_tcp_no_delay == expected, "TcpUdpListener TCP child lost its nodelay setting");

    socketmanagerDestroy();
    destroy(&combined_listener_node);
    destroy(&listener_node);
}

static void runDiscardBudgetSettingsCase(const char *value, bool accepted, uint64_t expected_budget)
{
    twfSetCase(value != NULL ? value : "omitted linger-max-discard-bytes defaults to 1 MiB");
    twfRequire(socketmanagerCreate() != NULL, "failed to create discard-budget constructor fixture SocketManager");
    node_t      connector_node     = nodeTcpConnectorGet();
    node_t      udp_connector_node = nodeTcpUdpConnectorGet();
    const char *socket_settings    = "{\"address\":\"127.0.0.1\",\"port\":8000}";
    const char *destinations       = "{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":8000,\"weight\":2},"
                                     "{\"address\":\"127.0.0.1\",\"port\":8001,\"weight\":1}]}";
    tunnel_t   *connector =
        constructSetting(&connector_node, "connector", NULL, destinations, "linger-max-discard-bytes", value);
    tunnel_t *udp_connector = constructSetting(
        &udp_connector_node, "combined-connector", NULL, socket_settings, "linger-max-discard-bytes", value);
    twfRequire((connector != NULL) == accepted,
               "TcpConnector accepted an invalid discard budget or rejected a valid one");
    twfRequire((udp_connector != NULL) == accepted, "TcpUdpConnector lost its TCP child's discard-budget validation");
    if (accepted)
    {
        const tcpconnector_tstate_t    *connector_state = tunnelGetState(connector);
        const tcpudpconnector_tstate_t *combined_state  = tunnelGetState(udp_connector);
        twfRequire(combined_state->tcp_node.instance != NULL && combined_state->udp_node.instance != NULL,
                   "combined budget fixture did not construct both transport legs");
        const tcpconnector_tstate_t *child_state = tunnelGetState(combined_state->tcp_node.instance);
        twfRequire(connector_state->destinations_count == 2 &&
                       connector_state->linger_max_discard_bytes == expected_budget &&
                       child_state->linger_max_discard_bytes == expected_budget,
                   "connector or combined TCP child lost its node-wide discard budget");
        twfRequire(connector_state->linger_on_normal_close && child_state->linger_on_normal_close,
                   "discard budget changed the ordinary linger setting");
    }
    socketmanagerDestroy();
    destroy(&udp_connector_node);
    destroy(&connector_node);
}

static void runCombinedBalanceModeCase(const char *mode, bool accepted)
{
    twfSetCase(accepted ? "combined connector shares one DNS provider"
                        : "UDP balance-mode failure rolls back the provider and TCP child");
    node_t      node      = nodeTcpUdpConnectorGet();
    const char *settings  = "{\"address\":\"127.0.0.1\",\"port\":8000,\"dns-behaviour\":{\"resolve\":true,"
                            "\"mode\":\"chain\",\"strategy\":\"prefer-ipv6\",\"servers\":[\"127.0.0.1:53\"],"
                            "\"dns-next\":\"dns-out\"}}";
    tunnel_t   *connector = constructSetting(&node, "combined-connector", NULL, settings, "balance-mode", mode);
    twfRequire((connector != NULL) == accepted, "combined connector lost UDP balance-mode validation");
    const cJSON *original = cJSON_GetObjectItemCaseSensitive(node.node_settings_json, "dns-behaviour");
    twfRequire(cJSON_HasObjectItem(original, "dns-next"), "private child setup modified the owner's DNS policy");
    if (accepted)
    {
        const tcpudpconnector_tstate_t *state = tunnelGetState(connector);
        twfRequire(state->resolver_node.instance != NULL &&
                       domainresolverTunnelStrategy(state->resolver_node.instance) == kDsPreferIpV6,
                   "shared DNS provider lost the configured strategy");
        const cJSON *filtered = cJSON_GetObjectItemCaseSensitive(state->tcp_node.node_settings_json, "dns-behaviour");
        twfRequire(state->tcp_node.node_settings_json == state->udp_node.node_settings_json &&
                       ! cJSON_HasObjectItem(filtered, "mode") && ! cJSON_HasObjectItem(filtered, "dns-next") &&
                       ! cJSON_HasObjectItem(filtered, "servers"),
                   "transport children did not share the filtered DNS policy");
        tunnel_t *tcp = tcpconnectorTunnelGetEntryTunnel(state->tcp_node.instance);
        tunnel_t *udp = udpconnectorTunnelGetEntryTunnel(state->udp_node.instance);
        twfRequire(domainresolverTunnelStrategy(tcp) == kDsPreferIpV6 &&
                       domainresolverTunnelStrategy(udp) == kDsPreferIpV6,
                   "transport children lost the configured DNS strategy");
    }
    destroy(&node);
}

static void runOppositeSettingsCase(bool listener_lingers)
{
    twfSetCase(listener_lingers ? "listener enables linger and connector disables it in one chain"
                                : "listener disables linger and connector enables it in one chain");
    twfRequire(socketmanagerCreate() != NULL, "failed to create chain fixture SocketManager");
    node_t      listener_node  = nodeTcpListenerGet();
    node_t      connector_node = nodeTcpConnectorGet();
    const char *settings       = "{\"address\":\"127.0.0.1\",\"port\":8000}";
    tunnel_t   *listener =
        construct(&listener_node, "listener", "connector", settings, listener_lingers ? "true" : "false");
    tunnel_t *connector = construct(&connector_node, "connector", NULL, settings, listener_lingers ? "false" : "true");
    twfRequire(listener != NULL && connector != NULL, "failed to construct opposite TCP settings");
    tunnel_chain_t *chain = tunnelchainCreate(1);
    tunnelBind(listener, connector);
    tunnelchainInsert(chain, listener);
    tunnelchainInsert(chain, connector);

    const tcplistener_tstate_t  *listener_state  = tunnelGetState(listener);
    const tcpconnector_tstate_t *connector_state = tunnelGetState(connector);
    twfRequire(listener_state->linger_on_normal_close == listener_lingers &&
                   connector_state->linger_on_normal_close == ! listener_lingers,
               "one endpoint's setting changed the other endpoint's close policy");

    socketmanagerDestroy();
    destroy(&connector_node);
    destroy(&listener_node);
    tunnelchainDestroy(chain);
}

int main(void)
{
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 0);
    GSTATE.domain_strategy = kDsPreferIpV4;
    runSettingsCase(NULL, true, true);
    runSettingsCase("true", true, true);
    runSettingsCase("false", true, false);
    runSettingsCase("null", false, false);
    runSettingsCase("\"true\"", false, false);
    runSettingsCase("1", false, false);
    runListenerNoDelaySettingsCase(NULL, true);
    runListenerNoDelaySettingsCase("true", true);
    runListenerNoDelaySettingsCase("false", false);
    runDiscardBudgetSettingsCase(NULL, true, UINT64_C(1048576));
    runDiscardBudgetSettingsCase("0", true, 0);
    runDiscardBudgetSettingsCase("1", true, 1);
    runDiscardBudgetSettingsCase("1048576", true, UINT64_C(1048576));
    runDiscardBudgetSettingsCase("9223372036854775807", true, INT64_MAX);
    runDiscardBudgetSettingsCase("-1", false, 0);
    runDiscardBudgetSettingsCase("1.5", false, 0);
    runDiscardBudgetSettingsCase("1048576.0", false, 0);
    runDiscardBudgetSettingsCase("1e6", false, 0);
    runDiscardBudgetSettingsCase("9223372036854775808", false, 0);
    runDiscardBudgetSettingsCase("18446744073709551615", false, 0);
    runDiscardBudgetSettingsCase("null", false, 0);
    runDiscardBudgetSettingsCase("true", false, 0);
    runDiscardBudgetSettingsCase("\"1048576\"", false, 0);
    runDiscardBudgetSettingsCase("[]", false, 0);
    runDiscardBudgetSettingsCase("{}", false, 0);
    runCombinedBalanceModeCase("\"connection\"", true);
    runCombinedBalanceModeCase("\"invalid\"", false);
    runOppositeSettingsCase(true);
    runOppositeSettingsCase(false);
    twfWorkerEnvTeardown(&env);
    return 0;
}
