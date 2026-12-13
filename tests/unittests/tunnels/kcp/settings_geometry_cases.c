/*
 * Configuration and packet geometry regressions for both KCP node constructors.
 * Runs within the paired fixture's initialized worker runtime. Both builds
 * exercise exact JSON types, defaults and MTU boundaries.
 * CTest: waterwall.kcp_session_unit (Debug and Release).
 */
#include "settings_geometry_cases.h"
#include "KcpClient/interface.h"
#include "KcpClient/structure.h"
#include "KcpServer/interface.h"
#include "KcpServer/structure.h"

static void settingsRequire(bool condition, const char *message)
{
    if (! condition)
    {
        fprintf(stderr, "KCP settings/geometry: %s\n", message);
        abort();
    }
}

static tunnel_t *settingsCreate(node_t *node, bool client, const char *json)
{
    *node                    = client ? nodeKcpClientGet() : nodeKcpServerGet();
    node->node_settings_json = cJSON_Parse(json);
    settingsRequire(node->node_settings_json != NULL, "fixture JSON failed to parse");
    return node->createHandle(node);
}

static void settingsDestroy(node_t *node, tunnel_t *tunnel)
{
    if (tunnel != NULL)
        tunnel->onDestroy(tunnel, wwLifecycleStartupRollback());
    cJSON_Delete(node->node_settings_json);
    memoryFree(node->type);
}

static const kcp_options_t *options(tunnel_t *tunnel, bool client)
{
    void *state = tunnelGetState(tunnel);
    return client ? &((kcpclient_tstate_t *) state)->options : &((kcpserver_tstate_t *) state)->options;
}

static void checkSendWindows(bool client)
{
    static const struct
    {
        const char *json;
        int         expected;
    } cases[] = {
        {"{\"fec\":true}", 787},
        {"{\"fec\":true,\"fec-data-shards\":4,\"fec-parity-shards\":2}", 682},
        {"{\"send-mtu\":9000}", 174},
        {"{\"send-mtu\":65535,\"fec\":true,\"fec-data-shards\":1,\"fec-parity-shards\":254}", 1},
        {"{\"send-mtu\":9000,\"fec\":true,\"kcp-send-window\":8192}", 8192},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        node_t    node;
        tunnel_t *tunnel = settingsCreate(&node, client, cases[i].json);
        settingsRequire(tunnel && options(tunnel, client)->kcp_send_window == cases[i].expected,
                        "send window ignored packet size, parity or explicit override");
        settingsDestroy(&node, tunnel);
    }
}

static void checkNode(bool client)
{
    checkSendWindows(client);
    static const char *invalid[] = {
        "{\"close-drain-timeout-ms\":0}",
        "{\"close-drain-timeout-ms\":-1}",
        "{\"close-drain-timeout-ms\":1.5}",
        "{\"close-drain-timeout-ms\":1e1}",
        "{\"close-drain-timeout-ms\":1.0}",
        "{\"close-drain-timeout-ms\":2147483648}",
        "{\"close-drain-timeout-ms\":9223372036854775808}",
        "{\"close-drain-timeout-ms\":null}",
        "{\"close-drain-timeout-ms\":true}",
        "{\"close-drain-timeout-ms\":\"30000\"}",
        "{\"kcp-send-window\":4294967306}",
        "{\"kcp-recv-window\":1024.5}",
        "{\"kcp-interval-ms\":\"55\"}",
        "{\"kcp-interval-ms\":9}",
        "{\"kcp-interval-ms\":5001}",
        "{\"kcp-initial-cwnd\":1.0}",
        "{\"kcp-initial-cwnd\":65536,\"kcp-send-window\":65536}",
        "{\"kcp-send-window\":7,\"kcp-initial-cwnd\":8}",
        "{\"kcp-resend\":1e1}",
        "{\"kcp-send-buffer-limit\":false}",
        "{\"kcp-rx-minrto-ms\":60001}",
        "{\"kcp-rx-minrto-ms\":0}",
        "{\"kcp-nodelay\":\"false\"}",
        "{\"kcp-no-congestion-control\":0}",
        "{\"fec\":null}",
        "{\"fec\":true,\"fec-data-shards\":3.5}",
        "{\"fec\":true,\"fec-parity-shards\":246}",
        "{\"fec\":true,\"fec-data-shards\":254}",
        "{\"ping-interval-ms\":2147483647}",
        "{\"no-recv-timeout-ms\":10000}",
        "{\"no-recv-timeout-ms\":20000.0}",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
    {
        node_t    node;
        tunnel_t *tunnel = settingsCreate(&node, client, invalid[i]);
        settingsRequire(tunnel == NULL, "invalid settings accepted");
        settingsDestroy(&node, tunnel);
    }
    static const char *valid[]    = {"{}", "{\"close-drain-timeout-ms\":1}", "{\"close-drain-timeout-ms\":2147483647}"};
    static const int   expected[] = {30000U, 1U, INT_MAX};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i)
    {
        node_t    node;
        tunnel_t *tunnel = settingsCreate(&node, client, valid[i]);
        settingsRequire(tunnel != NULL, "valid close interval rejected");
        const kcp_options_t *state = options(tunnel, client);
        settingsRequire(state->close_drain_timeout_ms == expected[i], "close interval/default changed");
        settingsDestroy(&node, tunnel);
    }
    static const char *invalid_ack_batch[] = {
        "{\"kcp-ack-batch\":-1}",
        "{\"kcp-ack-batch\":-0.5}",
        "{\"kcp-ack-batch\":32.5}",
        "{\"kcp-ack-batch\":1025}",
        "{\"kcp-ack-batch\":4294967296}",
        "{\"kcp-ack-batch\":null}",
        "{\"kcp-ack-batch\":true}",
        "{\"kcp-ack-batch\":\"32\"}",
        "{\"kcp-recv-window\":64,\"kcp-ack-batch\":65}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_ack_batch); ++i)
    {
        node_t    node;
        tunnel_t *tunnel = settingsCreate(&node, client, invalid_ack_batch[i]);
        settingsRequire(tunnel == NULL, "invalid kcp-ack-batch accepted");
        settingsDestroy(&node, tunnel);
    }
    static const char *valid_ack_batch[] = {
        "{}",
        "{\"kcp-ack-batch\":0}",
        "{\"kcp-ack-batch\":32}",
        "{\"kcp-recv-window\":64,\"kcp-ack-batch\":64}",
    };
    static const int expected_ack_batch[] = {16, 0, 32, 64};
    for (size_t i = 0; i < ARRAY_SIZE(valid_ack_batch); ++i)
    {
        node_t    node;
        tunnel_t *tunnel = settingsCreate(&node, client, valid_ack_batch[i]);
        settingsRequire(tunnel != NULL, "valid kcp-ack-batch rejected");
        settingsRequire(options(tunnel, client)->kcp_ack_batch == expected_ack_batch[i],
                        "kcp-ack-batch value/default changed");
        if (expected_ack_batch[i] == 64)
            settingsRequire(options(tunnel, client)->kcp_recv_window == 128, "effective receive minimum changed");
        settingsDestroy(&node, tunnel);
    }
    node_t    small_node;
    tunnel_t *small = settingsCreate(
        &small_node,
        client,
        "{\"kcp-send-window\":5,\"kcp-recv-window\":2,\"kcp-rx-minrto-ms\":60000,\"fec-data-shards\":false}");
    settingsRequire(small != NULL, "valid small windows or disabled FEC rejected");
    const kcp_options_t *limited = options(small, client);
    settingsRequire(limited->kcp_initial_cwnd == 5 && limited->kcp_ack_batch <= 2 && limited->kcp_rx_minrto_ms == 60000,
                    "derived settings ignored a small configured window or RTO ceiling");
    settingsDestroy(&small_node, small);
    static const char *invalid_send_mtu[] = {
        "{\"send-mtu\":null}",
        "{\"send-mtu\":true}",
        "{\"send-mtu\":\"1500\"}",
        "{\"send-mtu\":1500.5}",
        "{\"send-mtu\":-1}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_send_mtu); ++i)
    {
        node_t    node;
        tunnel_t *tunnel = settingsCreate(&node, client, invalid_send_mtu[i]);
        settingsRequire(tunnel == NULL, "invalid send-mtu accepted");
        settingsDestroy(&node, tunnel);
    }
    const uint16_t inherited_mtu = CORE_DEFAULT_MTU;
    node_t         inherited_node;
    tunnel_t      *inherited = settingsCreate(&inherited_node, client, "{}");
    settingsRequire(inherited != NULL, "inherited sending MTU rejected");
    settingsRequire(options(inherited, client)->send_mtu == inherited_mtu, "send-mtu did not inherit core misc.mtu");
    const kcp_options_t *defaults = options(inherited, client);
    settingsRequire(defaults->kcp_send_window == 1024 && defaults->kcp_recv_window == 1024 &&
                        defaults->kcp_initial_cwnd == 32 && defaults->kcp_no_congestion_control &&
                        defaults->kcp_interval_ms == 10 && defaults->kcp_send_buffer_limit == 0,
                    "default window, interval or pressure policy changed");
    node_t    explicit_node;
    tunnel_t *explicit_mtu = settingsCreate(&explicit_node, client, "{\"send-mtu\":1200}");
    settingsRequire(explicit_mtu != NULL, "explicit sending MTU rejected");
    settingsRequire(options(explicit_mtu, client)->send_mtu == 1200 && CORE_DEFAULT_MTU == inherited_mtu &&
                        options(inherited, client)->send_mtu == inherited_mtu,
                    "send-mtu override changed another node or the core default");
    settingsDestroy(&explicit_node, explicit_mtu);
    settingsDestroy(&inherited_node, inherited);
    for (unsigned fec = 0; fec < 2; ++fec)
    {
        const unsigned minimum = fec ? 126U : 118U;
        const unsigned cap_at  = fec ? 64076U : 64068U;
        const unsigned mtus[]  = {minimum - 1, minimum, minimum + 1, 1500, cap_at - 1, cap_at, 65535, 65536};
        for (size_t i = 0; i < sizeof(mtus) / sizeof(mtus[0]); ++i)
        {
            char json[128];
            snprintf(json, sizeof(json), "{\"send-mtu\":%u,\"fec\":%s}", mtus[i], fec ? "true" : "false");
            node_t    node;
            tunnel_t *tunnel = settingsCreate(&node, client, json);
            if (mtus[i] < minimum || mtus[i] > UINT16_MAX)
                settingsRequire(tunnel == NULL, "out-of-range MTU accepted");
            else
            {
                settingsRequire(tunnel != NULL, "valid boundary MTU rejected");
                const kcp_options_t *state        = options(tunnel, client);
                const int            expected_mtu = min((int) mtus[i] - 68 - (fec ? 8 : 0), 64000);
                const int            kcp_mtu      = kcpProtocolMtu(state);
                settingsRequire(kcp_mtu == expected_mtu, "outer session/FEC envelope was not deducted");
                settingsRequire(kcp_mtu - kKcpSegmentHeaderSize - kKcpFrameHeaderSize == expected_mtu - 25,
                                "application chunk geometry changed");
                settingsRequire(kcp_mtu + 68 + (fec ? 8 : 0) <= (int) mtus[i], "wire packet exceeded MTU");
            }
            settingsDestroy(&node, tunnel);
        }
    }
}

void kcpSettingsGeometryCases(void)
{
    checkNode(true);
    checkNode(false);
}
