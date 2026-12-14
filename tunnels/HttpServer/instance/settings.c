#include "structure.h"

#include "loggers/network_logger.h"

static bool parseExpectedMethod(httpserver_tstate_t *ts, const cJSON *settings)
{
    getStringFromJsonObjectOrDefault(&ts->expected_method, settings, "method", "POST");

    ts->expected_method_enum = httpMethodEnum(ts->expected_method);
    if (ts->expected_method_enum == kHttpCustomMethod)
    {
        LOGF("JSON Error: HttpServer->settings->method is invalid: %s", ts->expected_method);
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
        LOGF("JSON Error: HttpServer->settings->%s is invalid: %s", log_name, *dest);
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

static bool parseHttp1SplitSettings(httpserver_tstate_t *ts, const cJSON *settings)
{
    if (ts->h1_transport_mode != kHttpH1TransportSplit)
    {
        return true;
    }

    if (ts->version_mode != kHttpVersionModeHttp1)
    {
        LOGF("JSON Error: HttpServer split HTTP/1 transport requires http-version = 1/http1");
        return false;
    }

    if (ts->websocket_enabled)
    {
        LOGF("JSON Error: HttpServer split HTTP/1 transport cannot be combined with websocket mode");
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
                           ts->expected_method,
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

    parseSplitString(&ts->split_upload_path, split, upload, "upload-path", "path", ts->expected_path);
    parseSplitString(&ts->split_download_path, split, download, "download-path", "path", ts->expected_path);
    parseSplitString(&ts->split_id_name, split, NULL, "id-name", "name", "wwid");
    parseSplitString(&ts->split_direction_name, split, NULL, "direction-name", "name", "wwdir");
    parseSplitString(&ts->split_upload_value, split, NULL, "upload-value", "value", "upload");
    parseSplitString(&ts->split_download_value, split, NULL, "download-value", "value", "download");
    parseSplitString(&ts->split_token_name, split, NULL, "token-name", "name", "X-Waterwall-Token");
    getStringFromJsonObject(&ts->split_token, split, "token");

    if (! httpParsePlacement(split, "HttpServer", "id-placement", kHttpSplitPlacementQuery, &ts->split_id_placement) ||
        ! httpParsePlacement(
            split, "HttpServer", "direction-placement", kHttpSplitPlacementQuery, &ts->split_direction_placement) ||
        ! httpParsePlacement(
            split, "HttpServer", "token-placement", kHttpSplitPlacementHeader, &ts->split_token_placement))
        return false;

    return true;
}

static bool parseBasicFields(httpserver_tstate_t *ts, const cJSON *settings)
{
    getStringFromJsonObject(&ts->expected_host, settings, "host");
    getStringFromJsonObjectOrDefault(&ts->expected_path, settings, "path", "/");

    if (! parseExpectedMethod(ts, settings))
    {
        return false;
    }

    int64_t status = kHttpStatusOK;
    if (! jsonObjectFieldStringsAreExact(settings, "status") ||
        jsonGetObjectIntegerInRange(settings, "status", 100, 599, &status) == kJsonValueInvalid)
    {
        LOGF("JSON Error: HttpServer->settings->status must be an integer in 100..599");
        return false;
    }
    ts->status_code = (int) status;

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

    ts->headers = cJSON_GetObjectItemCaseSensitive(settings, "headers");

    getBoolFromJsonObjectOrDefault(
        &ts->no_split_upload_buffering_limit, settings, "no-split-upload-buffering-limit", false);

    return true;
}

static void parseUpgradeMode(httpserver_tstate_t *ts, const cJSON *settings)
{
    bool default_upgrade = (ts->version_mode == kHttpVersionModeBoth);
    getBoolFromJsonObjectOrDefault(&ts->enable_upgrade, settings, "upgrade", default_upgrade);
    getStringFromJsonObject(&ts->upgrade_protocol, settings, "upgrade-protocol");
    ts->upgrade_request_headers  = cJSON_GetObjectItemCaseSensitive(settings, "upgrade-request-headers");
    ts->upgrade_response_headers = cJSON_GetObjectItemCaseSensitive(settings, "upgrade-response-headers");
}

static void parseWebSocketMode(httpserver_tstate_t *ts, const cJSON *settings)
{
    getBoolFromJsonObjectOrDefault(&ts->verbose, settings, "verbose", false);
    getBoolFromJsonObjectOrDefault(&ts->websocket_enabled, settings, "websocket", false);

    if (ts->websocket_enabled)
    {
        getStringFromJsonObject(&ts->websocket_origin, settings, "websocket-origin");
        getStringFromJsonObject(&ts->websocket_subprotocol, settings, "websocket-subprotocol");
    }
}

static bool validateResponseSettings(const httpserver_tstate_t *ts)
{
    /* WebSocket generates its own handshake. An upgrade-capable server must
     * still support ordinary HTTP requests on the same node. */
    if (ts->websocket_enabled)
        return true;

    const bool             split  = ts->h1_transport_mode == kHttpH1TransportSplit;
    const enum http_method method = split ? ts->split_download_method_enum : ts->expected_method_enum;
    if (method == kHttpHead)
    {
        LOGF("JSON Error: HttpServer->settings->%s cannot be HEAD because the tunnel needs a response body",
             split ? "split.download-method" : "method");
        return false;
    }
    /* Ordinary HTTP/2 CONNECT omits :path. Even with a custom upgrade, "both" accepts direct HTTP/2. */
    if (method == kHttpConnect && ts->version_mode != kHttpVersionModeHttp1)
    {
        LOGF("JSON Error: HttpServer->settings->method cannot be CONNECT for HTTP/2 body transport. "
             "Use POST or set http-version to 1");
        return false;
    }

    const int status = ts->status_code;
    if (status < kHttpStatusOK || status == kHttpStatusNoContent || status == kHttpStatusResetContent ||
        status == kHttpStatusNotModified)
    {
        LOGF("JSON Error: HttpServer->settings->status %d does not allow a response body", status);
        return false;
    }
    return true;
}

bool httpserverParseSettings(httpserver_tstate_t *ts, const cJSON *settings)
{
    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: HttpServer->settings (object field) is empty or invalid");
        return false;
    }

    if (! httpParseVersion(settings, "HttpServer", kHttpVersionModeBoth, &ts->version_mode) ||
        ! httpParseHttp1Mode(settings, "HttpServer", &ts->h1_transport_mode) ||
        ! httpParseDrainTimeout(settings, "HttpServer", &ts->close_drain_timeout_ms) ||
        ! parseBasicFields(ts, settings) ||
        ! h2ParseLimits(
            settings, "HttpServer", &ts->h2_limits, kHttpServerHttp2StreamWindow, kHttpServerHttp2ConnectionWindow))
    {
        return false;
    }

    parseUpgradeMode(ts, settings);
    parseWebSocketMode(ts, settings);

    if (! parseHttp1SplitSettings(ts, settings) || ! validateResponseSettings(ts))
    {
        return false;
    }

    return true;
}
