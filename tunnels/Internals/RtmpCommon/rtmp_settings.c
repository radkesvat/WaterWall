#include "rtmp_tunnel.h"

#include "loggers/network_logger.h"

enum
{
    kRtmpDefaultBlockSize    = 16384,
    kRtmpSmallPeerWindow     = 1024 * 1024,
    kRtmpDefaultPeerWindow   = 2 * 1024 * 1024,
    kRtmpDefaultSetupTimeout = 10000,
    kRtmpDefaultSendTimeout  = 30000,
};

bool rtmpReadString(const cJSON *settings, const char *key, const char *fallback, char *target, size_t capacity,
                    const char *role)
{
    const cJSON *item  = cJSON_GetObjectItemCaseSensitive(settings, key);
    const char  *value = item == NULL ? fallback : (cJSON_IsString(item) ? item->valuestring : NULL);
    if (value == NULL || value[0] == '\0' || strlen(value) >= capacity ||
        (item != NULL && ! jsonObjectFieldStringsAreExact(settings, key)))
    {
        LOGF("%s: %s must be a nonempty string of at most %zu bytes", role, key, capacity - 1);
        return false;
    }
    memoryCopy(target, value, strlen(value) + 1);
    return true;
}

static bool rtmpReadInteger(const node_t *node, const char *key, uint32_t minimum, uint32_t maximum, uint32_t *target)
{
    int64_t value = *target;
    if (jsonGetObjectIntegerInRange(node->node_settings_json, key, minimum, maximum, &value) == kJsonValueInvalid)
    {
        LOGF("%s: %s must be an integer between %u and %u", node->type, key, minimum, maximum);
        return false;
    }
    *target = (uint32_t) value;
    return true;
}

bool rtmpValidateSettingsObject(const node_t *node)
{
    assert(node != NULL);
    const cJSON *settings = node->node_settings_json;
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("%s: settings must be an object", node->type);
        return false;
    }
    return true;
}

bool rtmpReadCommonSettings(node_t *node, rtmp_settings_t *parsed)
{
    const cJSON *settings = node->node_settings_json;
    const char  *role     = node->type;
    parsed->block_size    = kRtmpDefaultBlockSize;
    parsed->peer_bandwidth_window =
        RAM_PROFILE >= LARGE_RAM_PROFILE_THRESHOLD ? kRtmpDefaultPeerWindow : kRtmpSmallPeerWindow;
    parsed->setup_timeout_ms = kRtmpDefaultSetupTimeout;
    parsed->send_timeout_ms  = kRtmpDefaultSendTimeout;

    return rtmpReadString(settings, "app", "waterwall", parsed->app, sizeof(parsed->app), role) &&
           rtmpReadString(settings, "stream", "tunnel", parsed->stream, sizeof(parsed->stream), role) &&
           rtmpReadInteger(node, "payload-block-size", 1, RTMP_SESSION_DATA_MAX, &parsed->block_size) &&
           rtmpReadInteger(node,
                           "peer-bandwidth-window",
                           RTMP_SESSION_PEER_WINDOW_MIN,
                           RTMP_SESSION_PEER_WINDOW_MAX,
                           &parsed->peer_bandwidth_window) &&
           rtmpReadInteger(node, "handshake-timeout-ms", 1, INT32_MAX, &parsed->setup_timeout_ms) &&
           rtmpReadInteger(node, "send-stall-timeout-ms", 1, INT32_MAX, &parsed->send_timeout_ms);
}
