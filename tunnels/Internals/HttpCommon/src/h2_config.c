#include "HttpCommon/h2_config.h"
#include "HttpCommon/h2_data.h"
#include "loggers/network_logger.h"

static bool parseBytes(const cJSON *settings, const char *node_name, const char *key, int minimum, int64_t *value)
{
    if (! jsonObjectFieldStringsAreExact(settings, key) ||
        jsonGetObjectIntegerInRange(settings, key, minimum, INT32_MAX, value) == kJsonValueInvalid)
    {
        LOGF("JSON Error: %s->settings->%s must be an integer in %d..%d", node_name, key, minimum, INT32_MAX);
        return false;
    }
    return true;
}

bool h2ParseLimits(const cJSON *settings, const char *node_name, h2_limits_t *limits, uint32_t stream_default,
                   int32_t connection_default)
{
    int64_t data       = kH2DataDefaultLimit;
    int64_t stream     = stream_default;
    int64_t connection = connection_default;
    if (! parseBytes(settings, node_name, "http2-data-limit", kH2DataMinLimit, &data) ||
        ! parseBytes(settings, node_name, "http2-stream-window", NGHTTP2_INITIAL_WINDOW_SIZE, &stream) ||
        ! parseBytes(
            settings, node_name, "http2-connection-window", NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE, &connection))
        return false;

    *limits = (h2_limits_t) {
        .data_limit = (uint32_t) data, .stream_window = (uint32_t) stream, .connection_window = (int32_t) connection};
    return true;
}

static nghttp2_nv headerField(const char *name, const char *value)
{
    return (nghttp2_nv) {.name     = (uint8_t *) name,
                         .value    = (uint8_t *) value,
                         .namelen  = stringLength(name),
                         .valuelen = stringLength(value),
                         .flags    = NGHTTP2_NV_FLAG_NONE};
}

bool h2BuildHeaders(h2_headers_t *out, const h2_field_t *builtins, size_t count, const cJSON *extra,
                    bool (*skip)(const char *name, bool websocket), bool websocket)
{
    if (! cJSON_IsObject(extra))
        extra = NULL;
    const size_t extras = extra == NULL ? 0 : (size_t) cJSON_GetArraySize(extra);
    if (extras > SIZE_MAX / sizeof(nghttp2_nv) - count)
    {
        LOGF("HTTP/2: too many configured headers");
        return false;
    }

    out->fields = memoryAllocate((count + extras) * sizeof(nghttp2_nv));
    out->count  = 0;
    for (size_t i = 0; i < count; ++i)
    {
        if (builtins[i].value != NULL)
            out->fields[out->count++] = headerField(builtins[i].name, builtins[i].value);
    }
    const cJSON *field = NULL;
    cJSON_ArrayForEach(field, extra)
    {
        const char *name = field->string;
        if (! cJSON_IsString(field) || field->valuestring == NULL || name == NULL || name[0] == ':' ||
            skip(name, websocket) || stringAsciiCaseEquals(name, "upgrade") ||
            stringAsciiCaseEquals(name, "keep-alive") || stringAsciiCaseEquals(name, "proxy-connection") ||
            stringAsciiCaseEquals(name, "http2-settings"))
            continue;
        out->fields[out->count++] = headerField(name, field->valuestring);
    }
    return true;
}
