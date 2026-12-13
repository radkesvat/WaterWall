#include "KcpCommon/settings.h"
#include "loggers/network_logger.h"
#include "ww_fec.h"

/* IPv4 + UDP. An IPv6 path needs another 20 bytes of operator headroom. */
static int outerOverhead(bool fec)
{
    return 20 + 8 + kKcpEnvelopeSize + (fec ? kKcpFecOuterHeaderSize : 0);
}

int kcpProtocolMtu(const kcp_options_t *options)
{
    return min((int) options->send_mtu - outerOverhead(options->fec_enabled), kKcpMaximumPacketSize);
}

static bool readBool(const node_t *node, const char *key, bool fallback, bool *out)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(node->node_settings_json, key);
    if (item != NULL && ! cJSON_IsBool(item))
    {
        LOGF("JSON Error: %s->settings->%s must be a boolean", node->type, key);
        return false;
    }
    *out = item == NULL ? fallback : cJSON_IsTrue(item);
    return true;
}

static bool readInt(const node_t *node, const char *key, int fallback, int minimum, int maximum, int *out)
{
    int64_t value = fallback;
    if (jsonGetObjectIntegerInRange(node->node_settings_json, key, minimum, maximum, &value) == kJsonValueInvalid ||
        value < minimum || value > maximum)
    {
        LOGF("JSON Error: %s->settings->%s must be an integer in %d..%d", node->type, key, minimum, maximum);
        return false;
    }
    *out = (int) value;
    return true;
}

static bool readGeometry(kcp_options_t *options, const node_t *node)
{
    if (! readBool(node, "fec", false, &options->fec_enabled))
        return false;
    if (options->fec_enabled)
    {
        int data, parity;
        if (! readInt(node, "fec-data-shards", 10, 1, 254, &data) ||
            ! readInt(node, "fec-parity-shards", 3, 1, 255 - data, &parity))
            return false;
        options->fec_data_shards   = (uint8_t) data;
        options->fec_parity_shards = (uint8_t) parity;
    }

    int64_t                   send_mtu = CORE_DEFAULT_MTU;
    const int                 minimum  = kKcpMinimumPacketSize + outerOverhead(options->fec_enabled);
    const json_value_status_t status =
        jsonGetObjectIntegerInRange(node->node_settings_json, "send-mtu", minimum, UINT16_MAX, &send_mtu);
    if (status == kJsonValueInvalid || send_mtu < minimum || send_mtu > UINT16_MAX)
    {
        LOGF("JSON Error: %s->settings->send-mtu must be an integer in %d..65535%s",
             node->type,
             minimum,
             status == kJsonValueMissing ? " (unsupported core misc.mtu, set an explicit send-mtu)" : "");
        return false;
    }
    options->send_mtu = (uint16_t) send_mtu;
    return true;
}

static int defaultSendWindow(const kcp_options_t *options)
{
    /* A direct pair can deliver a full flight inside one callback. Leave room
     * for ACKs and a partial parity block in the 2 MiB nested input queue.
     * This is a sizing estimate, not an admission limit on explicit windows. */
    const int datagrams = min(kKcpDefaultMaxDatagrams, (1536 * 1024) / options->send_mtu);
    if (! options->fec_enabled)
        return datagrams;

    const int data = options->fec_data_shards;
    return max(1, datagrams * data / (data + options->fec_parity_shards));
}

bool kcpParseOptions(kcp_options_t *options, const node_t *node)
{
    *options = (kcp_options_t) {0};
    if (! readGeometry(options, node))
        return false;

    const int send_window = defaultSendWindow(options);
    if (! readBool(node, "kcp-nodelay", true, &options->kcp_nodelay) ||
        ! readBool(node, "kcp-no-congestion-control", true, &options->kcp_no_congestion_control) ||
        ! readInt(node, "kcp-interval-ms", 10, 10, 5000, &options->kcp_interval_ms) ||
        ! readInt(node, "kcp-resend", 2, 0, INT_MAX, &options->kcp_resend) ||
        ! readInt(node, "kcp-rx-minrto-ms", 30, 1, 60000, &options->kcp_rx_minrto_ms) ||
        ! readInt(node, "kcp-send-window", send_window, 1, INT_MAX, &options->kcp_send_window) ||
        ! readInt(node, "kcp-recv-window", 1024, 1, INT_MAX, &options->kcp_recv_window))
        return false;

    /* With a long interval even one partial batch can outlast a short drain. */
    options->default_ack_batch = cJSON_GetObjectItemCaseSensitive(node->node_settings_json, "kcp-ack-batch") == NULL;
    const int batch            = options->kcp_interval_ms == 10 ? min(16, options->kcp_recv_window) : 1;
    const int initial          = min(32, options->kcp_send_window);
    if (! readInt(node, "kcp-ack-batch", batch, 0, options->kcp_recv_window, &options->kcp_ack_batch) ||
        ! readInt(node,
                  "kcp-initial-cwnd",
                  initial,
                  1,
                  min(options->kcp_send_window, UINT16_MAX),
                  &options->kcp_initial_cwnd) ||
        ! readInt(node, "kcp-send-buffer-limit", 0, 0, INT_MAX, &options->kcp_send_buffer_limit) ||
        ! readInt(node, "ping-interval-ms", 10000, 1, INT_MAX - 1, &options->ping_interval_ms) ||
        ! readInt(
            node, "no-recv-timeout-ms", 30000, options->ping_interval_ms + 1, INT_MAX, &options->no_recv_timeout_ms) ||
        ! readInt(node, "close-drain-timeout-ms", 30000, 1, INT_MAX, &options->close_drain_timeout_ms))
        return false;

    /* Preserve the ACK bound for small configured windows. KCP needs space
     * for a complete fragmented message before it can drain the first segment. */
    if (options->kcp_recv_window < 128)
    {
        LOGW("%s: kcp-recv-window=%d uses KCP's minimum of 128 segments", node->type, options->kcp_recv_window);
        options->kcp_recv_window = 128;
    }
    return true;
}
