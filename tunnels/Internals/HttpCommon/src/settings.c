#include "HttpCommon/settings.h"

#include "loggers/network_logger.h"

bool httpParsePlacement(const cJSON *split, const char *node, const char *key, http_split_placement_t fallback,
                        http_split_placement_t *out)
{
    const cJSON *field = cJSON_GetObjectItemCaseSensitive(split, key);
    if (! cJSON_IsString(field))
    {
        *out = fallback;
        return true;
    }
    const char              *value            = field->valuestring;
    static const char *const query_aliases[]  = {"query", "query-parameter", "query-param", "param"};
    static const char *const header_aliases[] = {"header", "http-header"};
    static const char *const cookie_aliases[] = {"cookie", "cookies"};
    static const char *const path_aliases[]   = {"path", "path-segment", "path-template"};

    if (stringAsciiCaseEqualsAny(value, query_aliases, ARRAY_SIZE(query_aliases)))
    {
        *out = kHttpSplitPlacementQuery;
        return true;
    }
    if (stringAsciiCaseEqualsAny(value, header_aliases, ARRAY_SIZE(header_aliases)))
    {
        *out = kHttpSplitPlacementHeader;
        return true;
    }
    if (stringAsciiCaseEqualsAny(value, cookie_aliases, ARRAY_SIZE(cookie_aliases)))
    {
        *out = kHttpSplitPlacementCookie;
        return true;
    }
    if (stringAsciiCaseEqualsAny(value, path_aliases, ARRAY_SIZE(path_aliases)))
    {
        *out = kHttpSplitPlacementPath;
        return true;
    }

    LOGF("JSON Error: %s->settings->split.%s supports: query, header, cookie, path", node, key);
    return false;
}

bool httpParseVersion(const cJSON *settings, const char *node, http_version_mode_t fallback, http_version_mode_t *out)
{
    const cJSON *hv = cJSON_GetObjectItemCaseSensitive(settings, "http-version");
    if (hv == NULL)
    {
        *out = fallback;
        return true;
    }

    if (cJSON_IsNumber(hv))
    {
        /* valueint truncates fractional versions, including unsupported ones. */
        if (hv->valuedouble == 1.0 || hv->valuedouble == 1.1)
        {
            *out = kHttpVersionModeHttp1;
            return true;
        }
        if (hv->valuedouble == 2.0)
        {
            *out = kHttpVersionModeHttp2;
            return true;
        }
    }
    else if (cJSON_IsString(hv) && hv->valuestring != NULL)
    {
        static const char *const h1_aliases[]   = {"1.1", "http1", "http1.1", "1"};
        static const char *const h2_aliases[]   = {"2", "2.0", "http2", "h2"};
        static const char *const both_aliases[] = {"both", "any", "auto", "1.1+2"};

        if (stringAsciiCaseEqualsAny(hv->valuestring, h1_aliases, ARRAY_SIZE(h1_aliases)))
        {
            *out = kHttpVersionModeHttp1;
            return true;
        }
        if (stringAsciiCaseEqualsAny(hv->valuestring, h2_aliases, ARRAY_SIZE(h2_aliases)))
        {
            *out = kHttpVersionModeHttp2;
            return true;
        }
        if (stringAsciiCaseEqualsAny(hv->valuestring, both_aliases, ARRAY_SIZE(both_aliases)))
        {
            *out = kHttpVersionModeBoth;
            return true;
        }
    }

    LOGF("JSON Error: %s->settings->http-version must be 1, 1.1, 2 or a supported string such as 'both'", node);
    return false;
}

bool httpParseHttp1Mode(const cJSON *settings, const char *node, http_h1_transport_mode_t *out)
{
    *out = kHttpH1TransportSingle;

    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(settings, "http1-mode");
    if (! cJSON_IsString(mode) || mode->valuestring == NULL)
    {
        bool split_enabled = false;
        if (getBoolFromJsonObject(&split_enabled, settings, "http1-split") && split_enabled)
        {
            *out = kHttpH1TransportSplit;
        }
        return true;
    }

    static const char *const single_aliases[] = {"single", "classic", "legacy"};
    static const char *const split_aliases[]  = {"split", "half-duplex", "dual", "dual-connection"};

    if (stringAsciiCaseEqualsAny(mode->valuestring, single_aliases, ARRAY_SIZE(single_aliases)))
    {
        *out = kHttpH1TransportSingle;
        return true;
    }

    if (stringAsciiCaseEqualsAny(mode->valuestring, split_aliases, ARRAY_SIZE(split_aliases)))
    {
        *out = kHttpH1TransportSplit;
        return true;
    }

    LOGF("JSON Error: %s->settings->http1-mode supports: single, split", node);
    return false;
}

bool httpParseDrainTimeout(const cJSON *settings, const char *node, uint32_t *out)
{
    int64_t timeout_ms = kHttpDefaultCloseDrainTimeoutMs;
    if (! jsonObjectFieldStringsAreExact(settings, "close-drain-timeout-ms") ||
        jsonGetObjectIntegerInRange(settings, "close-drain-timeout-ms", 1, kHttpMaxCloseDrainTimeoutMs, &timeout_ms) ==
            kJsonValueInvalid)
    {
        LOGF("JSON Error: %s->settings->close-drain-timeout-ms must be an integer in 1..%d",
             node,
             kHttpMaxCloseDrainTimeoutMs);
        return false;
    }
    *out = (uint32_t) timeout_ms;
    return true;
}
