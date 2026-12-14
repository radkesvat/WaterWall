#include "transport.h"

#include "HttpCommon/http1.h"
#include "loggers/network_logger.h"

typedef struct httpserver_h1_request_info_s
{
    const char *method;
    const char *path;
    char        host[512];
    char        upgrade_value[256];
    char        http2_settings[512];
    char        sec_websocket_key[128];
    char        sec_websocket_protocol[256];
    char        origin[512];

    bool    transfer_chunked;
    bool    connection_upgrade;
    bool    connection_http2_settings;
    bool    has_upgrade_header;
    bool    upgrade_h2c;
    bool    upgrade_websocket;
    bool    has_http2_settings;
    bool    has_content_length;
    bool    has_sec_websocket_key;
    bool    has_sec_websocket_protocol;
    bool    has_origin;
    bool    has_sec_websocket_version;
    int64_t content_length;
    int     sec_websocket_version;
} httpserver_h1_request_info_t;

/* Borrow the complete request target from the bounded header. Keep the first
 * CRLF intact for httpFindHeaderValue() and the upgrade and split checks. */
const char *httpserverParseRequestLine(char *headers, const char **method, const char **path)
{
    const char *line_end = strstr(headers, "\r\n");
    if (line_end == NULL)
        return NULL;

    char *verb     = headers + strspn(headers, " \t");
    char *verb_end = verb + strcspn(verb, " \t\r\n");
    if (verb_end == verb || verb_end >= line_end)
        return NULL;
    char *target     = verb_end + strspn(verb_end, " \t");
    char *target_end = target + strcspn(target, " \t\r\n");
    if (target_end == target || target_end >= line_end)
        return NULL;

    *verb_end   = '\0';
    *target_end = '\0';
    *method     = verb;
    *path       = target;
    return line_end;
}

static const char *httpserverUpgradeProtocol(const httpserver_tstate_t *ts)
{
    assert(ts != NULL);

    if (ts->upgrade_protocol == NULL || ts->upgrade_protocol[0] == '\0')
    {
        return "h2c";
    }

    return ts->upgrade_protocol;
}

bool httpserverShouldSkipExtraHeader(const char *name, bool websocket_mode)
{
    assert(name != NULL);

    if (stringAsciiCaseEquals(name, "content-length"))
    {
        return true;
    }

    if (websocket_mode)
    {
        return stringAsciiCaseEquals(name, "connection") || stringAsciiCaseEquals(name, "upgrade") ||
               stringAsciiCaseEquals(name, "transfer-encoding") ||
               stringAsciiCaseEquals(name, "sec-websocket-accept") ||
               stringAsciiCaseEquals(name, "sec-websocket-protocol") ||
               stringAsciiCaseEquals(name, "sec-websocket-extensions") || stringAsciiCaseEquals(name, "content-type");
    }

    return stringAsciiCaseEquals(name, "connection") || stringAsciiCaseEquals(name, "transfer-encoding");
}

static bool sendTextDown(tunnel_t *t, line_t *l, const char *text)
{
    return httpserverSendBytesDown(t, l, text, (uint32_t) strlen(text));
}

/*
 * Waterwall Finish is a full teardown; there is no half-close. An HTTP body end
 * therefore reflects into Finish only for a split upload, where that upload is
 * a separate connection and body end is the in-band end-of-sender signal.
 */
static bool httpserverRequestEndReflectsFinish(const httpserver_lstate_t *ls)
{
    return ls->split_role == kHttpServerSplitRoleUpload;
}

static bool sendHeaders(tunnel_t *t, line_t *l, http1_header_t *out, const cJSON *extra, bool upgrade, bool websocket)
{
    if (cJSON_IsObject(extra))
    {
        const cJSON *field = NULL;
        cJSON_ArrayForEach(field, extra)
        {
            if (! cJSON_IsString(field) || field->valuestring == NULL || field->string == NULL)
                continue;
            if (upgrade ? httpShouldSkipUpgradeExtraHeader(field->string)
                        : httpserverShouldSkipExtraHeader(field->string, websocket))
                continue;
            if (! http1Append(out, "%s: %s\r\n", field->string, field->valuestring))
                return false;
        }
    }
    if (! http1Append(out, "\r\n"))
        return false;
    if (upgrade)
        return httpserverSendBytesDown(t, l, out->data, (uint32_t) out->length);

    /* A nested same-line Finish may start the body as soon as the previous
     * tunnel receives the headers. Hand off this bounded block whole. */
    sbuf_t *buf = httpFrameBuffer(lineGetBufferPool(l), out->length);
    sbufAppendBytesInPlace(buf, out->data, out->length);
    return httpserverSendRawDown(t, l, lineGetState(l, t), buf);
}

bool httpserverTransportSendHttp1ResponseHeaders(tunnel_t *t, line_t *l)
{
    const httpserver_tstate_t *ts = tunnelGetState(t);
    if (ts->verbose)
        LOGD("HttpServer: sending HTTP/1.1 response status=%d websocket=false", ts->status_code);

    http1_header_t out      = http1HeaderCreate();
    const bool     has_type = ts->content_type != kContentTypeNone && ts->content_type != kContentTypeUndefined;
    const bool     ok       = http1Append(&out,
                                "HTTP/1.1 %d %s\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n",
                                ts->status_code,
                                httpStatusReasonPhrase(ts->status_code)) &&
                    (! has_type || http1Append(&out, "Content-Type: %s\r\n", httpContentTypeStr(ts->content_type))) &&
                    sendHeaders(t, l, &out, ts->headers, false, false);
    memoryFree(out.data);
    return ok;
}

static bool sendSwitchingProtocols(tunnel_t *t, line_t *l, const char *protocol, const char *websocket_key)
{
    const httpserver_tstate_t *ts        = tunnelGetState(t);
    const bool                 websocket = websocket_key != NULL;
    http1_header_t             out       = http1HeaderCreate();
    bool ok = http1Append(&out, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n", protocol);
    if (websocket && ok)
    {
        char accept[128];
        httpBuildWebSocketAccept(websocket_key, accept, sizeof(accept));
        ok = accept[0] != '\0' && http1Append(&out, "Sec-WebSocket-Accept: %s\r\n", accept) &&
             (ts->websocket_subprotocol == NULL ||
              http1Append(&out, "Sec-WebSocket-Protocol: %s\r\n", ts->websocket_subprotocol));
    }
    ok = ok && sendHeaders(t, l, &out, websocket ? ts->headers : ts->upgrade_response_headers, ! websocket, websocket);
    memoryFree(out.data);
    return ok;
}

bool httpserverTransportSendHttp1FinalChunk(tunnel_t *t, line_t *l)
{
    return sendTextDown(t, l, "0\r\n\r\n");
}

bool httpserverTransportSendHttp1Chunk(tunnel_t *t, line_t *l, sbuf_t *payload)
{
    buffer_pool_t       *pool = lineGetBufferPool(l);
    httpserver_lstate_t *ls   = lineGetState(l, t);
    const uint32_t       length = sbufGetLength(payload);
    if (length == 0)
    {
        bufferpoolReuseBuffer(pool, payload);
        return true;
    }

    /* A uint32_t length takes at most eight hex digits and a CRLF. Reuse
     * even a large ready input when it fits. Bound each fallback allocation
     * to one 16 KiB chunk and publish any remainder before calling out. */
    enum
    {
        kMaxPrefix    = 10,
        kFallbackBody = 16 * 1024 - kMaxPrefix - 2
    };
    static_assert((unsigned) kMaxPrefix <= kHttpServerRequiredPaddingLeft, "HTTP chunk exceeds HttpServer padding");
    const size_t   headroom = sbufGetHeadroom(payload);
    const size_t   tailroom = sbufGetTailroom(payload);
    const uint32_t body_len = headroom >= kMaxPrefix && tailroom >= 2 ? length : min(length, (uint32_t) kFallbackBody);
    char           prefix[kMaxPrefix + 1];
    const int      prefix_len = snprintf(prefix, sizeof(prefix), "%x\r\n", body_len);
    assert(prefix_len > 0 && (size_t) prefix_len < sizeof(prefix));

    sbuf_t *frame;
    if (length == body_len && headroom >= (size_t) prefix_len && tailroom >= 2)
    {
        frame = payload;
        sbufShiftLeft(frame, prefix_len);
        sbufWrite(frame, prefix, prefix_len);
    }
    else
    {
        frame = httpFrameBuffer(pool, prefix_len + body_len + 2);
        sbufSetRecalculateChecksum(frame, sbufGetRecalculateChecksum(payload));
        sbufAppendBytesInPlace(frame, prefix, prefix_len);
        sbufAppendBytesInPlace(frame, sbufGetRawPtr(payload), body_len);
        if (body_len == length)
            bufferpoolReuseBuffer(pool, payload);
        else
        {
            sbufShiftRight(payload, body_len);
            ls->pending_down_active = payload;
        }
    }
    sbufAppendBytesInPlace(frame, "\r\n", 2);
    return httpserverSendRawDown(t, l, ls, frame);
}

static bool parseHttp1RequestHeaders(const char *fields, httpserver_h1_request_info_t *info)
{
    char *tmp  = stringDuplicate(fields + 2);
    char *line = tmp;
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
            else if (stringAsciiCaseEquals(key, "Connection"))
            {
                if (stringAsciiCaseContainsToken(value, "upgrade"))
                {
                    info->connection_upgrade = true;
                }
                if (stringAsciiCaseContainsToken(value, "http2-settings"))
                {
                    info->connection_http2_settings = true;
                }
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
            else if (stringAsciiCaseEquals(key, "HTTP2-Settings"))
            {
                if (info->has_http2_settings)
                {
                    memoryFree(tmp);
                    return false;
                }

                info->has_http2_settings = true;
                snprintf(info->http2_settings, sizeof(info->http2_settings), "%s", value);
            }
            else if (stringAsciiCaseEquals(key, "Host"))
            {
                snprintf(info->host, sizeof(info->host), "%s", value);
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
            else if (stringAsciiCaseEquals(key, "Sec-WebSocket-Key"))
            {
                info->has_sec_websocket_key = true;
                snprintf(info->sec_websocket_key, sizeof(info->sec_websocket_key), "%s", value);
            }
            else if (stringAsciiCaseEquals(key, "Sec-WebSocket-Protocol"))
            {
                info->has_sec_websocket_protocol = true;
                snprintf(info->sec_websocket_protocol, sizeof(info->sec_websocket_protocol), "%s", value);
            }
            else if (stringAsciiCaseEquals(key, "Origin"))
            {
                info->has_origin = true;
                snprintf(info->origin, sizeof(info->origin), "%s", value);
            }
            else if (stringAsciiCaseEquals(key, "Sec-WebSocket-Version"))
            {
                info->has_sec_websocket_version = true;
                info->sec_websocket_version     = atoi(value);
            }
        }

        line = next + 2;
    }

    memoryFree(tmp);
    return true;
}

const char *httpserverLogMethod(const char *method)
{
    /* Only canonical protocol names reach the log; unknown peer tokens may contain secrets. */
    return method != NULL ? httpMethodStr(httpMethodEnum(method)) : "<missing>";
}

static bool validateHttp1Request(const httpserver_tstate_t *ts, const httpserver_h1_request_info_t *info)
{
    if (ts->expected_method != NULL && ts->expected_method[0] != '\0' &&
        ! stringAsciiCaseEquals(ts->expected_method, info->method))
    {
        LOGW("HttpServer: method mismatch, expected=%s got=%s (expected_bytes=%zu, got_bytes=%zu)",
             httpserverLogMethod(ts->expected_method),
             httpserverLogMethod(info->method),
             httpserverLogTextBytes(ts->expected_method),
             httpserverLogTextBytes(info->method));
        return false;
    }

    if (ts->expected_path != NULL && ts->expected_path[0] != '\0' && stringCompare(ts->expected_path, info->path) != 0)
    {
        LOGW("HttpServer: path mismatch, expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_path),
             httpserverLogTextBytes(info->path));
        return false;
    }

    if (! httpserverAuthorityMatchesExpectedHost(ts->expected_host, info->host))
    {
        LOGW("HttpServer: host mismatch, expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_host),
             httpserverLogTextBytes(info->host));
        return false;
    }

    return true;
}

static bool validateWebSocketHttp1Request(const httpserver_tstate_t *ts, const httpserver_h1_request_info_t *info)
{
    if (! stringAsciiCaseEquals(info->method, "GET"))
    {
        LOGW("HttpServer: websocket HTTP/1.1 request must use GET");
        return false;
    }

    if (ts->expected_path != NULL && ts->expected_path[0] != '\0' && stringCompare(ts->expected_path, info->path) != 0)
    {
        LOGW("HttpServer: websocket path mismatch, expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_path),
             httpserverLogTextBytes(info->path));
        return false;
    }

    if (! httpserverAuthorityMatchesExpectedHost(ts->expected_host, info->host))
    {
        LOGW("HttpServer: websocket host mismatch expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_host),
             httpserverLogTextBytes(info->host));
        return false;
    }

    if (! info->connection_upgrade || ! info->upgrade_websocket || ! info->has_sec_websocket_key ||
        ! info->has_sec_websocket_version || info->sec_websocket_version != 13)
    {
        LOGW("HttpServer: websocket HTTP/1.1 handshake headers are invalid");
        return false;
    }

    if (info->transfer_chunked || (info->has_content_length && info->content_length > 0))
    {
        LOGW("HttpServer: websocket HTTP/1.1 upgrade request must not carry a body transfer-chunked=%s "
             "content-length=%" PRId64,
             boolToTrueFalse(info->transfer_chunked),
             info->content_length);
        return false;
    }

    if (ts->websocket_origin != NULL &&
        (! info->has_origin || ! stringAsciiCaseEquals(ts->websocket_origin, info->origin)))
    {
        LOGW("HttpServer: websocket origin mismatch");
        return false;
    }

    if (ts->websocket_subprotocol != NULL &&
        (! info->has_sec_websocket_protocol ||
         ! stringAsciiCaseContainsToken(info->sec_websocket_protocol, ts->websocket_subprotocol)))
    {
        LOGW("HttpServer: websocket subprotocol mismatch");
        return false;
    }

    return true;
}

bool httpserverTransportDetectRuntimeProtocol(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->runtime_proto != kHttpServerRuntimeUnknown)
    {
        return true;
    }

    httpserver_tstate_t *ts = tunnelGetState(t);

    if (ts->version_mode == kHttpVersionModeHttp1)
    {
        ls->runtime_proto = kHttpServerRuntimeHttp1;
        return true;
    }

    if (ts->version_mode == kHttpVersionModeHttp2)
    {
        return httpserverTransportEnsureHttp2Session(t, l, ls);
    }

    size_t len = bufferstreamGetLength(&ls->in_stream);
    if (len == 0)
    {
        return true;
    }

    size_t probe_len = min(len, (size_t) HTTP2_MAGIC_LEN);

    uint8_t probe_buf[HTTP2_MAGIC_LEN];
    bufferstreamCopyBytesAt(&ls->in_stream, 0, probe_buf, probe_len);

    bool magic_prefix = (memoryCompare(probe_buf, HTTP2_MAGIC, probe_len) == 0);

    if (magic_prefix)
    {
        if (len < HTTP2_MAGIC_LEN)
        {
            return true;
        }

        if (ts->verbose)
        {
            LOGD("HttpServer: detected direct HTTP/2 client preface");
        }
        return httpserverTransportEnsureHttp2Session(t, l, ls);
    }

    if (ts->verbose)
    {
        LOGD("HttpServer: detected HTTP/1.1 request stream");
    }
    ls->runtime_proto = kHttpServerRuntimeHttp1;
    return true;
}

bool httpserverTransportHandleHttp1RequestHeaderPhase(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->h1_headers_parsed)
    {
        return true;
    }

    size_t     header_end = 0;
    const bool complete   = bufferstreamFindDoubleCRLF(&ls->in_stream, &header_end);
    if ((complete ? header_end : bufferstreamGetLength(&ls->in_stream)) > kHttp1MaxHeaderBytes)
    {
        LOGE("HttpServer: request header exceeded maximum size");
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

    httpserver_h1_request_info_t info   = {0};
    const char                  *fields = httpserverParseRequestLine(header_text, &info.method, &info.path);

    lineReuseBuffer(l, header_buf);

    if (fields == NULL || ! parseHttp1RequestHeaders(fields, &info))
    {
        memoryFree(header_text);
        LOGE("HttpServer: invalid HTTP/1.1 request headers");
        return false;
    }

    if (info.transfer_chunked && info.has_content_length)
    {
        memoryFree(header_text);
        LOGE("HttpServer: invalid HTTP/1.1 request (both Transfer-Encoding and Content-Length)");
        return false;
    }

    httpserver_tstate_t *ts = tunnelGetState(t);
    if (ts->websocket_enabled)
    {
        if (ts->verbose)
        {
            LOGD("HttpServer: parsed websocket HTTP/1.1 request method_bytes=%zu path_bytes=%zu host_bytes=%zu "
                 "origin_bytes=%zu subprotocol_bytes=%zu "
                 "transfer-chunked=%s content-length=%" PRId64,
                 httpserverLogTextBytes(info.method),
                 httpserverLogTextBytes(info.path),
                 httpserverLogTextBytes(info.host),
                 httpserverLogTextBytes(info.has_origin ? info.origin : NULL),
                 httpserverLogTextBytes(info.has_sec_websocket_protocol ? info.sec_websocket_protocol : NULL),
                 boolToTrueFalse(info.transfer_chunked),
                 info.content_length);
        }

        if (! validateWebSocketHttp1Request(ts, &info))
        {
            memoryFree(header_text);
            return false;
        }

        ls->runtime_proto     = kHttpServerRuntimeHttp1;
        ls->h1_headers_parsed = true;
        ls->websocket_active  = true;

        /* The complete 101 uses the same handoff boundary as ordinary
         * response headers. A nested Finish can take over the queued frames. */
        ls->h1_response_headers_sent = true;
        ls->pending_down_draining    = true;
        if (! sendSwitchingProtocols(t, l, "websocket", info.sec_websocket_key) ||
            ! httpserverTransportDrainResponseBody(t, l, ls))
        {
            memoryFree(header_text);
            return false;
        }
        ls->pending_down_draining = false;
        memoryFree(header_text);
        return httpserverTransportDrainWebSocketUp(t, l, ls);
    }

    if (! validateHttp1Request(ts, &info))
    {
        memoryFree(header_text);
        return false;
    }

    if (ts->verbose)
    {
        LOGD("HttpServer: parsed HTTP/1.1 request method_bytes=%zu path_bytes=%zu host_bytes=%zu transfer-chunked=%s "
             "content-length=%s",
             httpserverLogTextBytes(info.method),
             httpserverLogTextBytes(info.path),
             httpserverLogTextBytes(info.host),
             boolToTrueFalse(info.transfer_chunked),
             boolToTrueFalse(info.has_content_length));
    }

    const bool has_body = info.transfer_chunked || (info.has_content_length && info.content_length > 0);
    if (info.connection_upgrade && info.has_upgrade_header && ! has_body)
    {
        const char *protocol = httpserverUpgradeProtocol(ts);
        const bool  h2c      = stringAsciiCaseEquals(protocol, "h2c");
        const bool  matches  = h2c ? info.connection_http2_settings && info.upgrade_h2c && info.has_http2_settings
                                   : stringAsciiCaseContainsToken(info.upgrade_value, protocol);
        const bool  accepted = ts->version_mode == kHttpVersionModeBoth && ts->enable_upgrade && matches &&
                              httpValidateRequiredHeaders(fields, ts->upgrade_request_headers);
        memoryFree(header_text);
        if (! accepted)
        {
            /* The client waits for 101 before uploading. A backend waiting for
             * that upload has no ordinary HTTP/1 request body to read. */
            LOGW("HttpServer: declined bodyless tunnel upgrade");
            return false;
        }

        ls->h1_headers_parsed = true;
        if (! h2c)
        {
            ls->runtime_proto = kHttpServerRuntimeUpgradedRaw;
            return sendSwitchingProtocols(t, l, protocol, NULL) && httpserverTransportFinishCustomUpgrade(t, l, ls);
        }
        /* Send 101 before initial HTTP/2 output. The caller feeds any
         * coalesced HTTP/2 tail after this handoff. */
        return httpserverPrepareH2c(t, l, ls, info.http2_settings) && sendSwitchingProtocols(t, l, "h2c", NULL) &&
               httpserverSendNghttp2Outbound(t, l, ls);
    }

    ls->runtime_proto     = kHttpServerRuntimeHttp1;
    ls->h1_headers_parsed = true;

    if (info.transfer_chunked)
    {
        ls->h1_body_mode  = kHttpServerH1BodyChunked;
        ls->chunk_decoder = (http_chunk_decoder_t) {0};
    }
    else if (info.has_content_length)
    {
        ls->h1_body_mode      = kHttpServerH1BodyContentLen;
        ls->h1_body_remaining = info.content_length;
        if (ls->h1_body_remaining == 0)
        {
            ls->h1_request_finished = true;
            if (httpserverRequestEndReflectsFinish(ls))
            {
                memoryFree(header_text);
                httpserverSplitFinishRequest(t, ls->split_main_line);
                return true;
            }
        }
    }
    else
    {
        ls->h1_body_mode        = kHttpServerH1BodyNone;
        ls->h1_request_finished = true;
        if (httpserverRequestEndReflectsFinish(ls))
        {
            memoryFree(header_text);
            httpserverSplitFinishRequest(t, ls->split_main_line);
            return true;
        }
    }

    memoryFree(header_text);
    return httpserverTransportFlushPendingDown(t, l, ls);
}

bool httpserverTransportDrainHttp1ChunkedRequestBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    while (true)
    {
        sbuf_t *body = NULL;
        switch (httpChunkDecoderStep(&ls->chunk_decoder, &ls->in_stream, &body))
        {
        case kHttpChunkNeedMore:
            return true;
        case kHttpChunkError:
            LOGW("HttpServer: invalid or oversized chunk framing");
            return false;
        case kHttpChunkDone:
            ls->h1_request_finished = true;
            if (httpserverRequestEndReflectsFinish(ls))
                httpserverSplitFinishRequest(t, ls->split_main_line);
            return true;
        case kHttpChunkData:
            if (! httpserverForwardUpstreamPayload(t, l, ls, body))
                return false;
            break;
        }
    }
}

bool httpserverTransportDrainHttp1RequestBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->h1_body_mode == kHttpServerH1BodyNone || ls->next_finished || ls->h1_request_finished)
    {
        /*
         * splitApplyParsedHeader() marks a bodyless split upload complete before
         * it can be paired. Once pairing supplies the main line, this call is
         * what forwards that already-recorded request end exactly once.
         */
        if (ls->h1_body_mode == kHttpServerH1BodyNone && ls->h1_request_finished &&
            httpserverRequestEndReflectsFinish(ls))
        {
            httpserverSplitFinishRequest(t, ls->split_main_line);
        }
        return true;
    }

    if (ls->h1_body_mode == kHttpServerH1BodyChunked)
    {
        return httpserverTransportDrainHttp1ChunkedRequestBody(t, l, ls);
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

        sbuf_t *buf = bufferstreamReadExact(&ls->in_stream, to_read);
        ls->h1_body_remaining -= (int64_t) to_read;

        if (! httpserverForwardUpstreamPayload(t, l, ls, buf))
        {
            return false;
        }
    }

    if (ls->h1_body_remaining == 0 && ! ls->next_finished)
    {
        ls->h1_request_finished = true;
        if (httpserverRequestEndReflectsFinish(ls))
        {
            httpserverSplitFinishRequest(t, ls->split_main_line);
        }
        return true;
    }

    return true;
}
