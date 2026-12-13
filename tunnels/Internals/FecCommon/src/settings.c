#include "settings.h"
#include "loggers/network_logger.h"

static bool readSetting(const node_t *node, const char *key, int64_t minimum, int64_t maximum, int64_t *value)
{
    const json_value_status_t status =
        jsonGetObjectIntegerInRange(node->node_settings_json, key, minimum, maximum, value);
    if (status == kJsonValueInvalid || *value < minimum || *value > maximum)
    {
        LOGF("JSON Error: %s->settings->%s must be an integer in %" PRId64 "..%" PRId64 "%s",
             node->type,
             key,
             minimum,
             maximum,
             status == kJsonValueMissing && strcmp(key, "send-mtu") == 0
                 ? " (unsupported core misc.mtu, set an explicit send-mtu)"
                 : "");
        return false;
    }
    return true;
}

bool fecParseSettings(const node_t *node, fec_options_t *options)
{
    if (node->node_settings_json != NULL && ! cJSON_IsObject(node->node_settings_json))
    {
        LOGF("JSON Error: %s->settings must be an object", node->type);
        return false;
    }
    int64_t data = 10, parity = 2;
    int64_t flush_ms = 20, receive_ms = 1000;
    int64_t mtu = CORE_DEFAULT_MTU;
    if (! readSetting(node, "data-shards", 1, 254, &data) ||
        ! readSetting(node, "parity-shards", 1, 255 - data, &parity) ||
        ! readSetting(node, "flush-interval-ms", 1, INT_MAX, &flush_ms) ||
        ! readSetting(node, "receive-timeout-ms", 1, INT_MAX, &receive_ms) ||
        ! readSetting(node, "send-mtu", kFecOverhead, UINT16_MAX, &mtu))
        return false;

    const bool large = RAM_PROFILE >= LARGE_RAM_PROFILE_THRESHOLD;
    *options         = (fec_options_t) {
                .data        = (uint8_t) data,
                .parity      = (uint8_t) parity,
                .max_payload = (uint16_t) (mtu - kFecOverhead),
                .flush_ms    = (uint32_t) flush_ms,
                .receive_ms  = (uint32_t) receive_ms,
                .block_limit = large ? 8U : 4U,
                .byte_limit  = (large ? 8U : 2U) * 1024U * 1024U,
    };
    return true;
}
