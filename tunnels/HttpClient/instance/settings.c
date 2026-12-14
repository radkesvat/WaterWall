#include "structure.h"

#include "loggers/network_logger.h"

static bool parseHttpMethod(httpclient_tstate_t *ts, const cJSON *settings)
{
    getStringFromJsonObjectOrDefault(&ts->method, settings, "method", "POST");

    ts->method_enum = httpMethodEnum(ts->method);
    if (ts->method_enum == kHttpCustomMethod)
    {
        LOGF("JSON Error: HttpClient->settings->method is invalid: %s", ts->method);
        return false;
    }

    return true;
}

static bool parseSplitMethod(char **dest, enum http_method *method_enum, const cJSON *root, const cJSON *side,
                             const char *root_key, const char *side_key, const char *def, const char *log_name)
{
    if ((side == NULL || ! getStringFromJsonObject(dest, side, side_key)) &&
        ! getStringFromJsonObject(dest, root, root_key))
    {
        *dest = stringDuplicate(def);
    }

    *method_enum = httpMethodEnum(*dest);
    if (*method_enum == kHttpCustomMethod)
    {
        LOGF("JSON Error: HttpClient->settings->%s is invalid: %s", log_name, *dest);
        return false;
    }

    return true;
}

static void parseSplitString(char **dest, const cJSON *root, const cJSON *side, const char *root_key,
                             const char *side_key, const char *def)
{
    if (side != NULL && getStringFromJsonObject(dest, side, side_key))
    {
        return;
    }

    if (getStringFromJsonObject(dest, root, root_key))
    {
        return;
    }

    *dest = stringDuplicate(def);
}

static bool parseHttp1SplitSettings(httpclient_tstate_t *ts, const cJSON *settings)
{
    if (ts->h1_transport_mode != kHttpH1TransportSplit)
    {
        return true;
    }

    if (ts->version_mode != kHttpVersionModeHttp1)
    {
        LOGF("JSON Error: HttpClient split HTTP/1 transport requires http-version = 1/http1");
        return false;
    }

    if (ts->websocket_enabled)
    {
        LOGF("JSON Error: HttpClient split HTTP/1 transport cannot be combined with websocket mode");
        return false;
    }

    const cJSON *split = cJSON_GetObjectItemCaseSensitive(settings, "split");
    if (! cJSON_IsObject(split))
    {
        split = settings;
    }

    const cJSON *upload   = cJSON_GetObjectItemCaseSensitive(split, "upload");
    const cJSON *download = cJSON_GetObjectItemCaseSensitive(split, "download");
    if (! cJSON_IsObject(upload))
    {
        upload = NULL;
    }
    if (! cJSON_IsObject(download))
    {
        download = NULL;
    }

    if (! parseSplitMethod(&ts->split_upload_method,
                           &ts->split_upload_method_enum,
                           split,
                           upload,
                           "upload-method",
                           "method",
                           ts->method,
                           "split.upload-method") ||
        ! parseSplitMethod(&ts->split_download_method,
                           &ts->split_download_method_enum,
                           split,
                           download,
                           "download-method",
                           "method",
                           "GET",
                           "split.download-method"))
    {
        return false;
    }

    parseSplitString(&ts->split_upload_path, split, upload, "upload-path", "path", ts->path);
    parseSplitString(&ts->split_download_path, split, download, "download-path", "path", ts->path);
    parseSplitString(&ts->split_id_name, split, NULL, "id-name", "name", "wwid");
    parseSplitString(&ts->split_direction_name, split, NULL, "direction-name", "name", "wwdir");
    parseSplitString(&ts->split_upload_value, split, NULL, "upload-value", "value", "upload");
    parseSplitString(&ts->split_download_value, split, NULL, "download-value", "value", "download");
    parseSplitString(&ts->split_cache_bypass_name, split, NULL, "cache-bypass-name", "name", "wwcb");
    parseSplitString(&ts->split_token_name, split, NULL, "token-name", "name", "X-Waterwall-Token");
    getStringFromJsonObject(&ts->split_token, split, "token");

    if (! httpParsePlacement(split, "HttpClient", "id-placement", kHttpSplitPlacementQuery, &ts->split_id_placement) ||
        ! httpParsePlacement(
            split, "HttpClient", "direction-placement", kHttpSplitPlacementQuery, &ts->split_direction_placement) ||
        ! httpParsePlacement(
            split, "HttpClient", "token-placement", kHttpSplitPlacementHeader, &ts->split_token_placement))
        return false;

    getBoolFromJsonObjectOrDefault(&ts->split_cache_bypass, split, "cache-bypass", true);

    ts->split_upload_headers = cJSON_GetObjectItemCaseSensitive(split, "upload-headers");
    if (! cJSON_IsObject(ts->split_upload_headers) && upload != NULL)
    {
        ts->split_upload_headers = cJSON_GetObjectItemCaseSensitive(upload, "headers");
    }

    ts->split_download_headers = cJSON_GetObjectItemCaseSensitive(split, "download-headers");
    if (! cJSON_IsObject(ts->split_download_headers) && download != NULL)
    {
        ts->split_download_headers = cJSON_GetObjectItemCaseSensitive(download, "headers");
    }

    return true;
}

static bool validateResponseMethod(const httpclient_tstate_t *ts)
{
    if (ts->websocket_enabled)
        return true;

    /* Only the download half of a split tunnel carries response data. */
    const bool             split  = ts->h1_transport_mode == kHttpH1TransportSplit;
    const enum http_method method = split ? ts->split_download_method_enum : ts->method_enum;
    if (method == kHttpHead)
    {
        LOGF("JSON Error: HttpClient->settings->%s cannot be HEAD because the tunnel needs a response body",
             split ? "split.download-method" : "method");
        return false;
    }
    /* Direct HTTP/2 and h2c both send :path and :scheme, which ordinary CONNECT forbids. */
    if (method == kHttpConnect && httpclientUsesOwnedCarrier(ts))
    {
        LOGF("JSON Error: HttpClient->settings->method cannot be CONNECT for HTTP/2 body transport. "
             "Use POST or set http-version to 1");
        return false;
    }
    return true;
}

static bool parseRequiredFields(httpclient_tstate_t *ts, const cJSON *settings)
{
    getStringFromJsonObjectOrDefault(&ts->path, settings, "path", "/");
    getStringFromJsonObjectOrDefault(&ts->scheme, settings, "scheme", "https");

    if (! parseHttpMethod(ts, settings))
    {
        return false;
    }

    char *content_type_buf = NULL;
    if (getStringFromJsonObject(&content_type_buf, settings, "content-type"))
    {
        ts->content_type = httpContentTypeEnum(content_type_buf);
        memoryFree(content_type_buf);
    }
    else
    {
        ts->content_type = kContentTypeNone;
    }

    return true;
}

static bool parseAuthority(httpclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *host = cJSON_GetObjectItemCaseSensitive(settings, "host");
    if (! cJSON_IsString(host) || host->valuestring == NULL || host->valuestring[0] == '\0')
    {
        LOGF("JSON Error: HttpClient->settings->host must be a non-empty string");
        return false;
    }

    const int default_port =
        stringAsciiCaseEquals(ts->scheme, "https") ? kHttpClientDefaultHttpsPort : kHttpClientDefaultHttp1Port;
    int64_t port = default_port;
    if (! jsonObjectFieldStringsAreExact(settings, "port") ||
        jsonGetObjectIntegerInRange(settings, "port", 1, UINT16_MAX, &port) == kJsonValueInvalid)
    {
        LOGF("JSON Error: HttpClient->settings->port must be an integer in 1..65535");
        return false;
    }

    const int length = port == default_port
                           ? snprintf(ts->authority, sizeof(ts->authority), "%s", host->valuestring)
                           : snprintf(ts->authority, sizeof(ts->authority), "%s:%d", host->valuestring, (int) port);
    if (length <= 0 || (size_t) length >= sizeof(ts->authority))
    {
        LOGF("JSON Error: HttpClient authority exceeds %zu bytes", sizeof(ts->authority) - 1);
        return false;
    }
    return true;
}

static httpclient_start_mode_t resolveStartMode(const httpclient_tstate_t *ts)
{
    if (ts->version_mode == kHttpVersionModeHttp1)
        return kHttpClientStartHttp1;
    if (ts->version_mode == kHttpVersionModeHttp2 || ! ts->enable_upgrade)
        return kHttpClientStartHttp2;
    if (ts->websocket_enabled)
        return kHttpClientStartHttp1;
    if (ts->upgrade_protocol != NULL && ts->upgrade_protocol[0] != '\0' &&
        ! stringAsciiCaseEquals(ts->upgrade_protocol, "h2c"))
        return kHttpClientStartRawUpgrade;
    return kHttpClientStartH2c;
}

static void parseUpgrade(httpclient_tstate_t *ts, const cJSON *settings)
{
    bool default_upgrade = (ts->version_mode == kHttpVersionModeBoth);
    getBoolFromJsonObjectOrDefault(&ts->enable_upgrade, settings, "upgrade", default_upgrade);

    ts->headers                  = cJSON_GetObjectItemCaseSensitive(settings, "headers");
    ts->upgrade_request_headers  = cJSON_GetObjectItemCaseSensitive(settings, "upgrade-request-headers");
    ts->upgrade_response_headers = cJSON_GetObjectItemCaseSensitive(settings, "upgrade-response-headers");
    getStringFromJsonObject(&ts->upgrade_protocol, settings, "upgrade-protocol");
}

static void parseUserAgentAndWebSocket(httpclient_tstate_t *ts, const cJSON *settings)
{
    getStringFromJsonObjectOrDefault(&ts->user_agent, settings, "user-agent", "WaterWall/1.x");
    getBoolFromJsonObjectOrDefault(&ts->verbose, settings, "verbose", false);

    getBoolFromJsonObjectOrDefault(&ts->websocket_enabled, settings, "websocket", false);

    if (ts->websocket_enabled)
    {
        getStringFromJsonObject(&ts->websocket_origin, settings, "websocket-origin");
        getStringFromJsonObject(&ts->websocket_subprotocol, settings, "websocket-subprotocol");
        getStringFromJsonObject(&ts->websocket_extensions, settings, "websocket-extensions");
    }
}

bool httpclientParseSettings(httpclient_tstate_t *ts, const cJSON *settings)
{
    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: HttpClient->settings (object field) is empty or invalid");
        return false;
    }

    if (! jsonObjectFieldStringsAreExact(settings, "stay-alive") ||
        jsonGetObjectBoolean(settings, "stay-alive", &ts->stay_alive) == kJsonValueInvalid)
    {
        LOGF("JSON Error: HttpClient->settings->stay-alive must be a boolean");
        return false;
    }

    if (! httpParseVersion(settings, "HttpClient", kHttpVersionModeHttp2, &ts->version_mode) ||
        ! httpParseHttp1Mode(settings, "HttpClient", &ts->h1_transport_mode) ||
        ! httpParseDrainTimeout(settings, "HttpClient", &ts->close_drain_timeout_ms) ||
        ! parseRequiredFields(ts, settings) || ! parseAuthority(ts, settings) ||
        ! h2ParseLimits(
            settings, "HttpClient", &ts->h2_limits, kHttpClientHttp2StreamWindow, kHttpClientHttp2ConnectionWindow))
    {
        return false;
    }

    parseUpgrade(ts, settings);
    parseUserAgentAndWebSocket(ts, settings);
    ts->start_mode = resolveStartMode(ts);

    if (! parseHttp1SplitSettings(ts, settings) || ! validateResponseMethod(ts))
    {
        return false;
    }

    return true;
}
