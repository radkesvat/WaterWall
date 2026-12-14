#include "transport.h"

#include "HttpCommon/http1.h"
#include "loggers/network_logger.h"

typedef struct httpclient_h1_response_info_s
{
    int     status_code;
    bool    transfer_chunked;
    bool    connection_upgrade;
    bool    has_upgrade_header;
    bool    upgrade_h2c;
    bool    upgrade_websocket;
    bool    has_content_length;
    bool    has_sec_websocket_accept;
    bool    has_sec_websocket_protocol;
    bool    sec_websocket_protocol_matches;
    bool    has_sec_websocket_extensions;
    int64_t content_length;
    char    sec_websocket_accept[128];
    size_t  sec_websocket_protocol_length;
    char    sec_websocket_extensions[256];
    char    upgrade_value[256];
} httpclient_h1_response_info_t;

static bool httpclientIsBodyFramingHeader(const char *name)
{
    return stringAsciiCaseEquals(name, "content-length") || stringAsciiCaseEquals(name, "transfer-encoding");
}

bool httpclientShouldSkipExtraHeader(const char *name, bool upgrade, bool websocket_mode)
{
    assert(name != NULL);
    if (httpclientIsBodyFramingHeader(name) || stringAsciiCaseEquals(name, "host") ||
        stringAsciiCaseEquals(name, "user-agent") || stringAsciiCaseEquals(name, "accept"))
    {
        return true;
    }

    if (! websocket_mode && ! upgrade)
        return stringAsciiCaseEquals(name, "connection");

    static const char *const websocket_fields[] = {
        "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions", "origin"};
    return httpShouldSkipUpgradeExtraHeader(name) ||
           (websocket_mode && stringAsciiCaseEqualsAny(name, websocket_fields, ARRAY_SIZE(websocket_fields)));
}

static void httpclientGenerateWebSocketKey(httpclient_lstate_t *ls)
{
    uint8_t raw_key[16];
    getRandomBytes(raw_key, sizeof(raw_key));

    int encoded = wwBase64Encode(raw_key, sizeof(raw_key), ls->websocket_key);
    assert(encoded == 24 && encoded < (int) sizeof(ls->websocket_key));

    ls->websocket_key[encoded] = '\0';
}

static bool sendTextUp(tunnel_t *t, line_t *l, const char *text)
{
    return httpclientSendBytesUp(t, l, text, (uint32_t) strlen(text));
}

static const char *httpclientSplitDirectionValue(const httpclient_tstate_t *ts, httpclient_split_role_t role)
{
    return role == kHttpClientSplitRoleDownload ? ts->split_download_value : ts->split_upload_value;
}

static const char *httpclientSplitMethod(const httpclient_tstate_t *ts, httpclient_split_role_t role)
{
    return role == kHttpClientSplitRoleDownload ? ts->split_download_method : ts->split_upload_method;
}

static const char *httpclientSplitPath(const httpclient_tstate_t *ts, httpclient_split_role_t role)
{
    return role == kHttpClientSplitRoleDownload ? ts->split_download_path : ts->split_upload_path;
}

static enum http_method httpclientEffectiveMethodEnum(const httpclient_tstate_t *ts, const httpclient_lstate_t *ls)
{
    if (ls->split_role == kHttpClientSplitRoleDownload)
    {
        return ts->split_download_method_enum;
    }
    if (ls->split_role == kHttpClientSplitRoleUpload)
    {
        return ts->split_upload_method_enum;
    }
    return ts->method_enum;
}

/* Expand the request target directly into the bounded HTTP/1 header.
 * Each query field uses exactly the value substituted into its template. */
static bool httpclientAppendSplitPath(http1_header_t *out, const httpclient_tstate_t *ts, const httpclient_lstate_t *ls)
{
    char cache[32];
    snprintf(cache, sizeof(cache), "%016" PRIx64, fastRand64());
    const bool query_token = ts->split_token != NULL && ts->split_token_placement == kHttpSplitPlacementQuery;
    const struct
    {
        const char *placeholder;
        const char *value;
        const char *query_name;
    } fields[] = {
        {"{id}", ls->split_id, ts->split_id_placement == kHttpSplitPlacementQuery ? ts->split_id_name : NULL},
        {"{direction}",
         httpclientSplitDirectionValue(ts, ls->split_role),
         ts->split_direction_placement == kHttpSplitPlacementQuery ? ts->split_direction_name : NULL},
        {"{token}", ts->split_token == NULL ? "" : ts->split_token, query_token ? ts->split_token_name : NULL},
        {"{cache}", cache, ts->split_cache_bypass ? ts->split_cache_bypass_name : NULL}};

    const size_t start = out->length;
    const char  *templ = httpclientSplitPath(ts, ls->split_role);
    while (*templ != '\0')
    {
        const char *literal = templ;
        while (*templ != '\0' && *templ != '{')
            ++templ;
        if (templ != literal)
        {
            if ((size_t) (templ - literal) >= kHttp1MaxHeaderBytes ||
                ! http1Append(out, "%.*s", (int) (templ - literal), literal))
                return false;
            continue;
        }
        size_t i = 0;
        while (i < ARRAY_SIZE(fields) && ! stringStartsWith(templ, fields[i].placeholder))
            ++i;
        if (i == ARRAY_SIZE(fields))
        {
            if (! http1Append(out, "{"))
                return false;
            ++templ;
            continue;
        }
        if (! http1Append(out, "%s", fields[i].value))
            return false;
        templ += strlen(fields[i].placeholder);
    }

    char separator = strchr(out->data + start, '?') == NULL ? '?' : '&';
    for (size_t i = 0; i < ARRAY_SIZE(fields); ++i)
    {
        if (fields[i].query_name == NULL)
            continue;
        if (! http1Append(out, "%c%s=%s", separator, fields[i].query_name, fields[i].value))
            return false;
        separator = '&';
    }
    return true;
}

static bool httpclientAppendSplitPlacementHeaders(http1_header_t *out, const httpclient_tstate_t *ts,
                                                  const httpclient_lstate_t *ls)
{
    const struct
    {
        http_split_placement_t placement;
        const char            *name;
        const char            *value;
    } fields[] = {
        {ts->split_id_placement, ts->split_id_name, ls->split_id},
        {ts->split_direction_placement, ts->split_direction_name, httpclientSplitDirectionValue(ts, ls->split_role)},
        {ts->split_token_placement, ts->split_token_name, ts->split_token}};

    for (size_t i = 0; i < ARRAY_SIZE(fields); ++i)
        if (fields[i].placement == kHttpSplitPlacementHeader && fields[i].value != NULL &&
            ! http1Append(out, "%s: %s\r\n", fields[i].name, fields[i].value))
            return false;

    bool cookie = false;
    for (size_t i = 0; i < ARRAY_SIZE(fields); ++i)
    {
        if (fields[i].placement != kHttpSplitPlacementCookie || fields[i].value == NULL)
            continue;
        if (! http1Append(out, "%s%s=%s", cookie ? "; " : "Cookie: ", fields[i].name, fields[i].value))
            return false;
        cookie = true;
    }
    return ! cookie || http1Append(out, "\r\n");
}

static bool appendExtraHeaders(http1_header_t *out, const cJSON *extra, bool upgrade, bool websocket)
{
    if (! cJSON_IsObject(extra))
        return true;
    const cJSON *field = NULL;
    cJSON_ArrayForEach(field, extra)
    {
        if (! cJSON_IsString(field) || field->valuestring == NULL || field->string == NULL ||
            httpclientShouldSkipExtraHeader(field->string, upgrade, websocket))
            continue;
        if (! http1Append(out, "%s: %s\r\n", field->string, field->valuestring))
            return false;
    }
    return true;
}

bool httpclientTransportSendHttp1RequestHeaders(tunnel_t *t, line_t *l)
{
    httpclient_tstate_t *ts         = tunnelGetState(t);
    httpclient_lstate_t *ls         = lineGetState(l, t);
    bool                 split_mode = (ts->h1_transport_mode == kHttpH1TransportSplit) &&
                      (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload);
    const bool websocket_mode    = ts->websocket_enabled;
    const bool custom_upgrade    = ts->start_mode == kHttpClientStartRawUpgrade;
    const bool upgrade_requested = custom_upgrade || ts->start_mode == kHttpClientStartH2c;
    const bool request_has_body  = ! split_mode || ls->split_role == kHttpClientSplitRoleUpload;

    http1_header_t out = http1HeaderCreate();

    const char *method = websocket_mode ? "GET" : (split_mode ? httpclientSplitMethod(ts, ls->split_role) : ts->method);
    if (! http1Append(&out, "%s ", method))
        goto too_large;
    const bool path_ok = split_mode ? httpclientAppendSplitPath(&out, ts, ls) : http1Append(&out, "%s", ts->path);
    if (! path_ok)
        goto too_large;

    if (ts->verbose)
    {
        LOGD("HttpClient: sending HTTP/1.1 request method_bytes=%zu host_bytes=%zu path_bytes=%zu websocket=%s "
             "h2c-upgrade=%s",
             httpclientLogTextBytes(method),
             httpclientLogTextBytes(ts->authority),
             out.length - strlen(method) - 1,
             boolToTrueFalse(websocket_mode),
             boolToTrueFalse(upgrade_requested && ! custom_upgrade));
    }

    /* A split half or opening Upgrade can override the common Accept for this request only. */
    const cJSON *request_headers = upgrade_requested ? ts->upgrade_request_headers : NULL;
    if (split_mode)
        request_headers =
            ls->split_role == kHttpClientSplitRoleDownload ? ts->split_download_headers : ts->split_upload_headers;
    const char *accept = cJSON_GetStringValue(cJSON_GetObjectItem(request_headers, "Accept"));
    if (accept == NULL)
        accept = cJSON_GetStringValue(cJSON_GetObjectItem(ts->headers, "Accept"));

    if (! http1Append(&out, " HTTP/1.1\r\nHost: %s\r\n", ts->authority) ||
        ! http1Append(&out, "User-Agent: %s\r\n", ts->user_agent) ||
        ! http1Append(&out, "Accept: %s\r\n", accept == NULL ? "*/*" : accept))
        goto too_large;

    if (websocket_mode)
    {
        httpclientGenerateWebSocketKey(ls);

        if (! http1Append(&out, "Connection: Upgrade\r\n") || ! http1Append(&out, "Upgrade: websocket\r\n") ||
            ! http1Append(&out, "Sec-WebSocket-Version: 13\r\n") ||
            ! http1Append(&out, "Sec-WebSocket-Key: %s\r\n", ls->websocket_key))
            goto too_large;

        if (ts->websocket_origin != NULL && ! http1Append(&out, "Origin: %s\r\n", ts->websocket_origin))
            goto too_large;

        if (ts->websocket_subprotocol != NULL &&
            ! http1Append(&out, "Sec-WebSocket-Protocol: %s\r\n", ts->websocket_subprotocol))
            goto too_large;

        if (ts->websocket_extensions != NULL &&
            ! http1Append(&out, "Sec-WebSocket-Extensions: %s\r\n", ts->websocket_extensions))
            goto too_large;
    }
    else if (upgrade_requested)
    {
        if (! custom_upgrade && (ts->upgrade_settings_b64 == NULL || ts->upgrade_settings_payload == NULL ||
                                 ts->upgrade_settings_payload_len == 0))
        {
            LOGE("HttpClient: HTTP2-Settings is not initialized");
            memoryFree(out.data);
            return false;
        }

        if (! custom_upgrade)
        {
            if (! http1Append(&out, "Connection: Upgrade, HTTP2-Settings\r\n") ||
                ! http1Append(&out, "Upgrade: h2c\r\n") ||
                ! http1Append(&out, "HTTP2-Settings: %s\r\n", ts->upgrade_settings_b64))
                goto too_large;
        }
        else if (! http1Append(&out, "Connection: Upgrade\r\n") ||
                 ! http1Append(&out, "Upgrade: %s\r\n", ts->upgrade_protocol))
            goto too_large;

        if (cJSON_IsObject(request_headers))
        {
            const cJSON *header = NULL;
            cJSON_ArrayForEach(header, request_headers)
            {
                if (! cJSON_IsString(header) || header->valuestring == NULL || header->string == NULL)
                {
                    continue;
                }

                if (httpShouldSkipUpgradeExtraHeader(header->string) || httpclientIsBodyFramingHeader(header->string) ||
                    stringAsciiCaseEquals(header->string, "accept"))
                {
                    continue;
                }

                if (! http1Append(&out, "%s: %s\r\n", header->string, header->valuestring))
                    goto too_large;
            }
        }
    }
    else
    {
        if (request_has_body)
        {
            if (! http1Append(&out, "Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n"))
                goto too_large;
        }
        else if (! http1Append(&out, "Connection: keep-alive\r\nCache-Control: no-store\r\nPragma: no-cache\r\n"))
            goto too_large;
    }

    if (ts->content_type != kContentTypeNone && ts->content_type != kContentTypeUndefined)
    {
        if (! http1Append(&out, "Content-Type: %s\r\n", httpContentTypeStr(ts->content_type)))
            goto too_large;
    }

    if (split_mode && ! httpclientAppendSplitPlacementHeaders(&out, ts, ls))
        goto too_large;

    if (! appendExtraHeaders(&out, ts->headers, upgrade_requested, websocket_mode))
        goto too_large;
    if (split_mode && ! appendExtraHeaders(&out, request_headers, false, false))
        goto too_large;
    if (! http1Append(&out, "\r\n"))
        goto too_large;

    /* Init/Est and header output may synchronously admit body input. Keep it
     * behind the complete opening header, including a synchronous 101 handoff. */
    const bool startup_in_progress = ls->startup_in_progress;
    ls->startup_in_progress        = true;
    ls->h1_write_in_progress       = true;
    bool ok                        = httpclientSendBytesUp(t, l, out.data, (uint32_t) out.length);
    memoryFree(out.data);
    if (! ok || ls->split_retiring)
        return false;

    ls->startup_in_progress = startup_in_progress;
    if (split_mode && ls->split_role == kHttpClientSplitRoleUpload)
    {
        /* split.c releases the upload FIFO after both complete request headers. */
        ls->split_upload_started = true;
        return true;
    }
    ls->h1_write_in_progress = false;
    if (custom_upgrade && ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
        return httpclientTransportFinishCustomUpgrade(t, l, ls);

    /* Ordinary HTTP/1 needs no response before releasing its startup FIFO.
     * WebSocket and upgrade paths retain their existing readiness barriers. */
    return httpclientTransportFlushPendingUp(t, l, ls);

too_large:
    LOGE("HttpClient: request headers are too large");
    memoryFree(out.data);
    return false;
}

bool httpclientTransportSendHttp1FinalChunk(tunnel_t *t, line_t *l)
{
    return sendTextUp(t, l, "0\r\n\r\n");
}

bool httpclientTransportDrainHttp1Upload(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    while (! ls->websocket_close_sent)
    {
        sbuf_t *payload      = ls->h1_active_upload;
        ls->h1_active_upload = NULL;
        if (payload == NULL)
            payload = bufferqueuePopFront(&ls->pending_up);
        if (payload == NULL)
            break;
        if (ls->websocket_active)
        {
            if (! httpclientTransportSendWebSocketData(t, l, ls, payload))
                return false;
            continue;
        }
        if (sbufGetLength(payload) == 0)
        {
            bufferpoolReuseBuffer(pool, payload);
            continue;
        }

        uint32_t body_len = min(sbufGetLength(payload), (uint32_t) kHttpClientHttp1ChunkBodyBytes);
        char     chunk_prefix[16];
        int      prefix_len = snprintf(chunk_prefix, sizeof(chunk_prefix), "%x\r\n", body_len);
        assert(prefix_len > 0 && (size_t) prefix_len < sizeof(chunk_prefix));
        uint32_t framed_len = (uint32_t) prefix_len + body_len + 2;
        sbuf_t  *framed;

        if (body_len == sbufGetLength(payload) && sbufGetHeadroom(payload) >= (uint32_t) prefix_len &&
            sbufGetWritableCapacity(payload) - body_len >= 2)
        {
            /* Preserve the original allocation when the complete chunk fits. */
            framed  = payload;
            payload = NULL;
            sbufShiftLeft(framed, prefix_len);
            sbufSetLength(framed, framed_len);
            sbufWrite(framed, chunk_prefix, prefix_len);
        }
        else
        {
            framed = bufferpoolGetBestFit(pool, framed_len, bufferpoolGetLargeBufferPadding(pool));
            sbufSetLength(framed, framed_len);
            sbufWrite(framed, chunk_prefix, prefix_len);
            memoryCopyLarge(sbufGetMutablePtr(framed) + prefix_len, sbufGetRawPtr(payload), body_len);
            sbufShiftRight(payload, body_len);
            if (sbufGetLength(payload) == 0)
            {
                bufferpoolReuseBuffer(pool, payload);
                payload = NULL;
            }
        }
        memoryCopy(sbufGetMutablePtr(framed) + framed_len - 2, "\r\n", 2);

        /* A source Finish can take over this exact write during the
         * handoff. A transport Finish instead releases the suffix. */
        ls->h1_active_upload = payload;
        if (! httpclientSendRawUp(t, l, ls, framed))
            return false;
    }
    return true;
}

bool httpclientTransportSendHttp1ChunkedPayload(tunnel_t *t, line_t *l, sbuf_t *payload)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(! httpclientCanSendUpstream(ls)))
    {
        lineReuseBuffer(l, payload);
        return false;
    }
    if (sbufGetLength(payload) == 0)
    {
        lineReuseBuffer(l, payload);
        return true;
    }

    if (ls->h1_write_in_progress)
    {
        size_t bytes  = sbufGetLength(payload);
        size_t charge = sbufGetAllocationCharge(payload);
        if (bytes > kHttpClientHttp1NestedMaxBytes || charge > kHttpClientHttp1NestedMaxCharge ||

            bufferqueueGetLength(&ls->pending_up) > kHttpClientHttp1NestedMaxBytes - bytes ||
            bufferqueueGetCharge(&ls->pending_up) > kHttpClientHttp1NestedMaxCharge - charge)
        {
            lineReuseBuffer(l, payload);
            LOGW("HttpClient: nested HTTP/1 payload limit exceeded");
            return false;
        }
        return httpclientQueuePendingUp(l, ls, payload);
    }

    /* A nested delivery must follow the entire older input, including its last
     * chunk. These admitted batches finish within this synchronous dispatch. */
    ls->h1_write_in_progress = true;
    ls->h1_active_upload     = payload;
    if (! httpclientTransportDrainHttp1Upload(t, l, ls))
        return false;
    ls->h1_write_in_progress = false;
    return true;
}

static bool parseHttp1ResponseHeaders(const char *headers, const char *expected_protocol,
                                      httpclient_h1_response_info_t *info)
{
    assert(headers != NULL && info != NULL);

    *info = (httpclient_h1_response_info_t) {0};

    char *tmp = stringDuplicate(headers);

    char *line_end = strstr(tmp, "\r\n");
    if (line_end == NULL)
    {
        memoryFree(tmp);
        return false;
    }

    *line_end = '\0';

    int status_code = 0;
    if (sscanf(tmp, "HTTP/%*d.%*d %d", &status_code) != 1)
    {
        memoryFree(tmp);
        return false;
    }
    info->status_code = status_code;

    char *line = line_end + 2;
    while (*line != '\0')
    {
        char *next = strstr(line, "\r\n");
        if (next == NULL)
        {
            break;
        }

        *next = '\0';

        if (*line == '\0')
        {
            break;
        }

        char *colon = strchr(line, ':');
        if (colon != NULL)
        {
            *colon      = '\0';
            char *key   = line;
            char *value = colon + 1;

            while (*value == ' ' || *value == '\t')
            {
                ++value;
            }

            if (stringAsciiCaseEquals(key, "Transfer-Encoding") && stringAsciiCaseContainsToken(value, "chunked"))
            {
                info->transfer_chunked = true;
            }
            else if (stringAsciiCaseEquals(key, "Connection") && stringAsciiCaseContainsToken(value, "upgrade"))
            {
                info->connection_upgrade = true;
            }
            else if (stringAsciiCaseEquals(key, "Upgrade") && stringAsciiCaseContainsToken(value, "h2c"))
            {
                info->has_upgrade_header = true;
                snprintf(info->upgrade_value, sizeof(info->upgrade_value), "%s", value);
                info->upgrade_h2c = true;
            }
            else if (stringAsciiCaseEquals(key, "Upgrade") && stringAsciiCaseContainsToken(value, "websocket"))
            {
                info->has_upgrade_header = true;
                snprintf(info->upgrade_value, sizeof(info->upgrade_value), "%s", value);
                info->upgrade_websocket = true;
            }
            else if (stringAsciiCaseEquals(key, "Upgrade"))
            {
                info->has_upgrade_header = true;
                snprintf(info->upgrade_value, sizeof(info->upgrade_value), "%s", value);
            }
            else if (stringAsciiCaseEquals(key, "Content-Length"))
            {
                int64_t parsed = 0;
                if (! httpParseContentLength(value, &parsed))
                {
                    memoryFree(tmp);
                    return false;
                }

                if (! info->has_content_length)
                {
                    info->has_content_length = true;
                    info->content_length     = parsed;
                }
                else if (info->content_length != parsed)
                {
                    memoryFree(tmp);
                    return false;
                }
            }
            else if (stringAsciiCaseEquals(key, "Sec-WebSocket-Accept"))
            {
                info->has_sec_websocket_accept = true;
                snprintf(info->sec_websocket_accept, sizeof(info->sec_websocket_accept), "%s", value);
            }
            else if (stringAsciiCaseEquals(key, "Sec-WebSocket-Protocol"))
            {
                size_t len = strlen(value);
                while (len > 0 && (value[len - 1] == ' ' || value[len - 1] == '\t'))
                    --len;
                info->has_sec_websocket_protocol = true;
                info->sec_websocket_protocol_length = len;
                info->sec_websocket_protocol_matches =
                    httpclientWebSocketProtocolMatches(expected_protocol, value, len);
            }
            else if (stringAsciiCaseEquals(key, "Sec-WebSocket-Extensions"))
            {
                info->has_sec_websocket_extensions = true;
                snprintf(info->sec_websocket_extensions, sizeof(info->sec_websocket_extensions), "%s", value);
            }
        }

        line = next + 2;
    }

    memoryFree(tmp);
    return true;
}

bool httpclientTransportHandleHttp1ResponseHeaderPhase(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    while (! ls->h1_headers_parsed)
    {
        size_t     header_end = 0;
        const bool complete   = bufferstreamFindDoubleCRLF(&ls->in_stream, &header_end);
        if ((complete ? header_end : bufferstreamGetLength(&ls->in_stream)) > kHttp1MaxHeaderBytes)
        {
            LOGE("HttpClient: response header exceeded maximum size");
            return false;
        }

        if (! complete)
        {
            return true;
        }

        sbuf_t *header_buf = bufferstreamReadExact(&ls->in_stream, header_end);

        char *header_text = memoryAllocate(header_end + 1);
        memoryCopy(header_text, sbufGetRawPtr(header_buf), header_end);
        header_text[header_end] = '\0';

        const httpclient_tstate_t    *ts = tunnelGetState(t);
        httpclient_h1_response_info_t info;
        bool parsed_ok = parseHttp1ResponseHeaders(header_text, ts->websocket_subprotocol, &info);

        lineReuseBuffer(l, header_buf);

        if (! parsed_ok)
        {
            memoryFree(header_text);
            LOGE("HttpClient: invalid HTTP/1.1 response headers");
            return false;
        }

        if (info.status_code >= 100 && info.status_code < 200 && info.status_code != 101)
        {
            memoryFree(header_text);
            continue;
        }

        if (ts->websocket_enabled)
        {
            if (ts->verbose)
            {
                LOGD("HttpClient: parsed websocket HTTP/1.1 response status=%d connection-upgrade=%s "
                     "upgrade-websocket=%s accept_bytes=%zu protocol_bytes=%zu extensions_bytes=%zu",
                     info.status_code,
                     boolToTrueFalse(info.connection_upgrade),
                     boolToTrueFalse(info.upgrade_websocket),
                     httpclientLogTextBytes(info.has_sec_websocket_accept ? info.sec_websocket_accept : NULL),
                     info.sec_websocket_protocol_length,
                     httpclientLogTextBytes(info.has_sec_websocket_extensions ? info.sec_websocket_extensions : NULL));
            }

            if (info.status_code != 101 || ! info.connection_upgrade || ! info.upgrade_websocket ||
                ! info.has_sec_websocket_accept)
            {
                LOGE("HttpClient: websocket HTTP/1.1 handshake was rejected status=%d connection-upgrade=%s "
                     "upgrade-websocket=%s accept=%s",
                     info.status_code,
                     boolToTrueFalse(info.connection_upgrade),
                     boolToTrueFalse(info.upgrade_websocket),
                     boolToTrueFalse(info.has_sec_websocket_accept));
                memoryFree(header_text);
                return false;
            }

            char expected_accept[128];
            httpBuildWebSocketAccept(ls->websocket_key, expected_accept, sizeof(expected_accept));
            if (expected_accept[0] == '\0' || ! stringAsciiCaseEquals(expected_accept, info.sec_websocket_accept))
            {
                LOGE("HttpClient: websocket Sec-WebSocket-Accept validation failed expected_bytes=%zu got_bytes=%zu",
                     httpclientLogTextBytes(expected_accept),
                     httpclientLogTextBytes(info.has_sec_websocket_accept ? info.sec_websocket_accept : NULL));
                memoryFree(header_text);
                return false;
            }

            if (ts->websocket_subprotocol != NULL)
            {
                if (! info.sec_websocket_protocol_matches)
                {
                    LOGE("HttpClient: websocket subprotocol negotiation failed expected_bytes=%zu got_bytes=%zu",
                         httpclientLogTextBytes(ts->websocket_subprotocol),
                         info.sec_websocket_protocol_length);
                    memoryFree(header_text);
                    return false;
                }
            }
            else if (info.has_sec_websocket_protocol)
            {
                LOGE("HttpClient: websocket server selected an unexpected subprotocol_bytes=%zu",
                     info.sec_websocket_protocol_length);
                memoryFree(header_text);
                return false;
            }

            if (info.has_sec_websocket_extensions)
            {
                LOGE("HttpClient: websocket server selected unsupported extensions_bytes=%zu",
                     httpclientLogTextBytes(info.sec_websocket_extensions));
                memoryFree(header_text);
                return false;
            }

            ls->runtime_proto     = kHttpClientRuntimeHttp1;
            ls->h1_headers_parsed = true;
            ls->websocket_active  = true;

            if (ts->verbose)
            {
                LOGD("HttpClient: websocket HTTP/1.1 handshake accepted protocol_bytes=%zu",
                     info.sec_websocket_protocol_length);
            }

            /* The receive loop releases the upload only after decoding the
             * complete delivery, including a possible peer Close. */
            memoryFree(header_text);
            return httpclientTransportDrainWebSocketDown(t, l, ls);
        }

        if (info.status_code == 101)
        {
            if (ls->runtime_proto == kHttpClientRuntimeWaitUpgrade && info.connection_upgrade &&
                ts->start_mode == kHttpClientStartRawUpgrade && info.has_upgrade_header &&
                stringAsciiCaseContainsToken(info.upgrade_value, ts->upgrade_protocol) &&
                httpValidateRequiredHeaders(header_text, ts->upgrade_response_headers))
            {
                ls->h1_headers_parsed = true;
                ls->runtime_proto     = kHttpClientRuntimeUpgradedRaw;
                if (ts->verbose)
                {
                    LOGD("HttpClient: accepted HTTP/1.1 custom upgrade protocol_bytes=%zu",
                         httpclientLogTextBytes(ts->upgrade_protocol));
                }
                memoryFree(header_text);
                return httpclientTransportFinishCustomUpgrade(t, l, ls);
            }

            if (ls->runtime_proto == kHttpClientRuntimeWaitUpgrade && info.connection_upgrade &&
                ts->start_mode == kHttpClientStartH2c && info.upgrade_h2c &&
                httpValidateRequiredHeaders(header_text, ts->upgrade_response_headers))
            {
                ls->runtime_proto     = kHttpClientRuntimeAfterUpgrade;
                ls->h1_headers_parsed = true;

                if (! httpclientTransportHandleUpgradeAccepted(t, l, ls))
                {
                    memoryFree(header_text);
                    return false;
                }

                memoryFree(header_text);

                while (! bufferstreamIsEmpty(&ls->in_stream))
                {
                    sbuf_t *leftover = bufferstreamTakeChunk(&ls->in_stream);
                    if (! httpclientTransportFeedHttp2Input(t, l, ls, leftover))
                    {
                        return false;
                    }
                }

                return httpclientTransportFlushPendingUp(t, l, ls);
            }

            memoryFree(header_text);
            LOGE("HttpClient: unexpected HTTP/1.1 101 response");
            return false;
        }

        if (ls->runtime_proto == kHttpClientRuntimeWaitUpgrade)
        {
            /* The bodyless request is complete. Sending queued chunks now
             * would put unframed bytes after it on the same connection. */
            LOGW("HttpClient: HTTP/1.1 upgrade declined with status %d", info.status_code);
            memoryFree(header_text);
            return false;
        }

        ls->runtime_proto     = kHttpClientRuntimeHttp1;
        ls->h1_headers_parsed = true;

        if (ts->verbose)
        {
            LOGD("HttpClient: parsed HTTP/1.1 response status=%d chunked=%s content-length=%s body-remaining=%" PRId64,
                 info.status_code,
                 boolToTrueFalse(info.transfer_chunked),
                 boolToTrueFalse(info.has_content_length),
                 info.content_length);
        }

        if (info.transfer_chunked && info.has_content_length)
        {
            LOGE("HttpClient: invalid HTTP/1.1 response (both Transfer-Encoding and Content-Length)");
            memoryFree(header_text);
            return false;
        }

        bool response_has_no_body = false;
        if (info.status_code == 204 || info.status_code == 304)
        {
            response_has_no_body = true;
        }

        if (httpclientEffectiveMethodEnum(ts, ls) == kHttpHead)
        {
            response_has_no_body = true;
        }

        if (response_has_no_body)
        {
            ls->h1_body_mode      = kHttpClientH1BodyNone;
            ls->response_complete = true;
            memoryFree(header_text);
            return true;
        }

        if (info.transfer_chunked)
        {
            ls->h1_body_mode  = kHttpClientH1BodyChunked;
            ls->chunk_decoder = (http_chunk_decoder_t) {0};
        }
        else if (info.has_content_length)
        {
            ls->h1_body_mode      = kHttpClientH1BodyContentLen;
            ls->h1_body_remaining = info.content_length;
            if (ls->h1_body_remaining == 0)
            {
                ls->response_complete = true;
                memoryFree(header_text);
                return true;
            }
        }
        else
        {
            ls->h1_body_mode = kHttpClientH1BodyUntilClose;
        }

        memoryFree(header_text);
        return httpclientTransportFlushPendingUp(t, l, ls);
    }

    return true;
}

bool httpclientTransportDrainHttp1ChunkedBody(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    while (true)
    {
        sbuf_t *body = NULL;
        switch (httpChunkDecoderStep(&ls->chunk_decoder, &ls->in_stream, &body))
        {
        case kHttpChunkNeedMore:
            return true;
        case kHttpChunkError:
            LOGW("HttpClient: invalid or oversized chunk framing");
            return false;
        case kHttpChunkDone:
            ls->response_complete = true;
            return true;
        case kHttpChunkData:
            if (! httpclientForwardDownstreamPayload(t, l, ls, body))
                return false;
            break;
        }
    }
}

bool httpclientTransportDrainHttp1Body(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->prev_finished || ls->h1_body_mode == kHttpClientH1BodyNone || ls->response_complete)
    {
        return true;
    }

    if (ls->h1_body_mode == kHttpClientH1BodyChunked)
    {
        return httpclientTransportDrainHttp1ChunkedBody(t, l, ls);
    }

    if (ls->h1_body_mode == kHttpClientH1BodyUntilClose)
    {
        while (! bufferstreamIsEmpty(&ls->in_stream))
        {
            sbuf_t *buf = bufferstreamTakeChunk(&ls->in_stream);
            if (! httpclientForwardDownstreamPayload(t, l, ls, buf))
            {
                return false;
            }
        }
        return true;
    }

    while (ls->h1_body_remaining > 0)
    {
        size_t available = bufferstreamGetLength(&ls->in_stream);
        if (available == 0)
        {
            return true;
        }

        uint64_t to_read64 = min((uint64_t) available, (uint64_t) ls->h1_body_remaining);
        size_t   to_read   = (size_t) to_read64;
        sbuf_t  *buf       = bufferstreamReadExact(&ls->in_stream, to_read);

        ls->h1_body_remaining -= (int64_t) to_read;

        if (! httpclientForwardDownstreamPayload(t, l, ls, buf))
        {
            return false;
        }
    }

    if (ls->h1_body_remaining == 0 && ! ls->prev_finished)
    {
        ls->response_complete = true;
        return true;
    }

    return true;
}
