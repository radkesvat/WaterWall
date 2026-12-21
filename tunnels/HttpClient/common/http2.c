#include "transport.h"

#include "loggers/network_logger.h"

enum
{
    kHttpClientNghttp2RecvChunkBytes = 16U * 1024U
};

static h2_data_result_t httpclientSubmitNextHttp2Data(httpclient_lstate_t *ls);

size_t httpclientBuildHttp2Settings(const httpclient_tstate_t *ts,
                                    nghttp2_settings_entry     settings[kHttpClientHttp2SettingsMaxCount])
{
    settings[0] = (nghttp2_settings_entry) {NGHTTP2_SETTINGS_HEADER_TABLE_SIZE, 65536};
    settings[1] = (nghttp2_settings_entry) {NGHTTP2_SETTINGS_ENABLE_PUSH, 0};
    settings[2] = (nghttp2_settings_entry) {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, ts->h2_limits.stream_window};
    settings[3] = (nghttp2_settings_entry) {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, 262144};
    if (ts->websocket_enabled)
    {
        settings[4] = (nghttp2_settings_entry) {NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1};
        return 5;
    }
    return 4;
}

static bool sendNghttp2OutboundFrames(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (UNLIKELY(! httpclientCanSendUpstream(ls)))
    {
        return false;
    }

    buffer_pool_t *pool      = lineGetBufferPool(l);
    uint32_t       max_chunk = bufferpoolGetLargeBufferSize(pool);
    if (max_chunk == 0)
    {
        return false;
    }

    if (httpclientSubmitNextHttp2Data(ls).status == H2_DATA_FAILED)
    {
        return false;
    }

    size_t   written = 0;
    unsigned frames  = 0;
    while (true)
    {
        if (! httpclientCloseDrainAllowed(ls))
            return false;
        if (ls->h2_output.waiting)
            return true;
        if (ls->next_paused || tunnelDeliveryPending(l, true) || written >= kTunnelPayloadHandoffBytes || frames >= 64)
            return h2OutputWait(&ls->h2_output, l, true, ls->next_paused, httpclientResumeHttp2, ls);
        const uint8_t *data = NULL;
        nghttp2_ssize  len  = nghttp2_session_mem_send2(ls->session, &data);

        if (len < 0)
        {
            LOGE("HttpClient: nghttp2_session_mem_send2 failed");
            return false;
        }

        if (len == 0)
        {
            h2_data_result_t result = httpclientSubmitNextHttp2Data(ls);
            if (result.status == H2_DATA_FAILED)
            {
                return false;
            }
            if (result.status == H2_DATA_STARTED)
            {
                continue;
            }
            break;
        }

        if ((uint64_t) len > UINT32_MAX)
        {
            LOGE("HttpClient: outgoing HTTP/2 frame exceeds buffer limits");
            return false;
        }

        written += (size_t) len;
        ++frames;
        uint32_t       rem = (uint32_t) len;
        const uint8_t *ptr = data;
        while (rem > 0)
        {
            uint32_t chunk = min(rem, max_chunk);
            sbuf_t  *buf   = httpDataBuffer(pool, chunk);

            sbufSetLength(buf, chunk);
            sbufWriteLarge(buf, ptr, chunk);

            tunnelNextUpstreamPayload(t, l, buf);

            ptr += chunk;
            rem -= chunk;
        }
    }

    /* nghttp2 finishes a GOAWAY after the last accepted stream settles. */
    return ! ls->h2_stream_failed &&
           (! ls->prev_finished || nghttp2_session_want_read(ls->session) || nghttp2_session_want_write(ls->session));
}

static void releaseHttp2Source(void *userdata)
{
    httpclient_lstate_t *ls = userdata;
    tunnel_t            *t  = ls->tunnel;
    if (! lineCanStartWork(ls->line, t) || ls->h2_output.waiting || ls->prev_finished || ! ls->application_line ||
        ! lineCanStartWork(ls->application_line, t) ||
        h2DataPendingBytes(&ls->h2_data) >= kHttpClientHttp2ResumeDataBytes)
        return;
    ls->h2_source_paused = false;
    if (! ls->next_paused)
        tunnelPrevDownstreamResume(t, ls->application_line);
}

static bool sendNghttp2Outbound(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    /* The carrier frame or the separate application owns this send. No
     * second mem_send2 can invalidate a span during a wire handoff. */
    if (! sendNghttp2OutboundFrames(t, l, ls))
        return false;
    if (ls->line_role != kHttpClientLineCarrier || ls->prev_finished)
        return true;
    const size_t pending = h2DataPendingBytes(&ls->h2_data);
    if (! ls->h2_source_paused && pending > kHttpClientHttp2PauseDataBytes)
    {
        ls->h2_source_paused = true;
        if (! ls->next_paused)
            tunnelPrevDownstreamPause(t, ls->application_line);
    }
    else if (ls->h2_source_paused && ! ls->h2_output.waiting && pending < kHttpClientHttp2ResumeDataBytes)
    {
        /* WINDOW_UPDATE can queue the writes that create transport
         * pressure. Keep the provider's hold until those writes settle. */
        return tunnelAfterLinkedFeedback(l, ls->application_line, &ls->h2_resume, releaseHttp2Source, ls);
    }
    return true;
}

void httpclientResumeHttp2(void *userdata)
{
    httpclient_lstate_t *ls = userdata;
    tunnel_t            *t  = ls->tunnel;
    line_t              *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    ls->h2_output.waiting = false;
    if (! sendNghttp2Outbound(t, l, ls))
        httpclientTransportCloseBothDirections(t, l, ls);
    else
        httpclientProgressClose(t, l, ls);
}

static sbuf_t *httpclientCollectHttp2Startup(line_t *l, httpclient_lstate_t *ls)
{
    const httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (nghttp2_session_set_local_window_size(ls->session, NGHTTP2_FLAG_NONE, 0, ts->h2_limits.connection_window) != 0)
    {
        LOGE("HttpClient: failed to set HTTP/2 connection window");
        return NULL;
    }

    /* Only the preface, SETTINGS and connection WINDOW_UPDATE are queued here.
     * Copy each library span before asking for the next; HEADERS stay separate. */
    const uint32_t startup_limit = NGHTTP2_CLIENT_MAGIC_LEN + 9 + 6 * kHttpClientHttp2SettingsMaxCount + 13;
    sbuf_t        *startup       = httpFrameBuffer(lineGetBufferPool(l), startup_limit);
    while (true)
    {
        const uint8_t *data = NULL;
        nghttp2_ssize  len  = nghttp2_session_mem_send2(ls->session, &data);
        if (len < 0 || (uint64_t) len > startup_limit - sbufGetLength(startup))
        {
            LOGE("HttpClient: failed to serialize HTTP/2 startup");
            lineReuseBuffer(l, startup);
            return NULL;
        }
        if (len == 0)
        {
            return startup;
        }
        sbufAppendBytesInPlace(startup, data, (size_t) len);
    }
}

static bool httpclientSendHttp2Startup(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *startup)
{
    tunnelNextUpstreamPayload(t, l, startup);
    return sendNghttp2Outbound(t, l, ls);
}

static h2_data_result_t httpclientSubmitNextHttp2Data(httpclient_lstate_t *ls)
{
    if (! ls->h2_request_headers_sent)
    {
        return (h2_data_result_t) {.status = H2_DATA_IDLE};
    }

    h2_data_result_t result = h2DataTrySubmit(&ls->h2_data, ls->session, ls->h2_stream_id);
    if (result.status == H2_DATA_FAILED)
    {
        LOGE("HttpClient: nghttp2_submit_data failed stream_id=%d rc=%d", ls->h2_stream_id, result.nghttp2_error);
    }
    return result;
}

/* nghttp2 labels only the first response block HCAT_RESPONSE. After 1xx,
 * HCAT_HEADERS may carry another interim response or the final handshake.
 * Once the final response arrives, trailers cannot renegotiate it. */
static bool isResponseHeaderBlock(const httpclient_lstate_t *ls, const nghttp2_frame *frame)
{
    return ! ls->h2_headers_received && frame->hd.type == NGHTTP2_HEADERS &&
           (frame->headers.cat == NGHTTP2_HCAT_RESPONSE || frame->headers.cat == NGHTTP2_HCAT_HEADERS) &&
           (ls->h2_stream_id == 0 || frame->hd.stream_id == ls->h2_stream_id);
}

static int httpclientOnHeaderCallback(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name,
                                      size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                                      void *userdata)
{
    discard session;
    discard flags;

    if (userdata == NULL || frame == NULL || name == NULL || value == NULL)
    {
        return 0;
    }

    httpclient_lstate_t *ls = (httpclient_lstate_t *) userdata;
    httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);

    if (! ts->websocket_enabled || ! isResponseHeaderBlock(ls, frame))
    {
        return 0;
    }

    if (namelen == 7 && memoryCompare(name, ":status", 7) == 0)
    {
        char   status_buf[8];
        size_t copy_len = min(valuelen, sizeof(status_buf) - 1U);
        memoryCopy(status_buf, value, copy_len);
        status_buf[copy_len]         = '\0';
        ls->websocket_h2_status_code = atoi(status_buf);
        ls->websocket_h2_status_seen = true;
        return 0;
    }

    if (namelen == 22 && memoryCompare(name, "sec-websocket-protocol", 22) == 0)
    {
        ls->websocket_h2_protocol_seen   = true;
        ls->websocket_h2_protocol_length = valuelen;
        ls->websocket_h2_protocol_matches =
            httpclientWebSocketProtocolMatches(ts->websocket_subprotocol, value, valuelen);
        return 0;
    }

    if (namelen == 24 && memoryCompare(name, "sec-websocket-extensions", 24) == 0)
    {
        ls->websocket_h2_extensions_seen = true;
    }

    return 0;
}

static int httpclientOnDataChunkRecvCallback(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                                             const uint8_t *data, size_t len, void *userdata)
{
    discard session;
    discard flags;

    if (userdata == NULL || len == 0)
    {
        return 0;
    }

    httpclient_lstate_t *ls = (httpclient_lstate_t *) userdata;

    if (ls->h2_stream_id != 0 && stream_id != ls->h2_stream_id)
    {
        return 0;
    }

    /* A detached upload still needs to see a peer Close, even in the same
     * delivery as CONNECT success. Discard its decoded body at handoff. */
    const httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (ls->websocket_close_received || (ls->prev_finished && (! ts->websocket_enabled || ls->websocket_close_sent)))
        return 0;

    buffer_pool_t *pool      = lineGetBufferPool(ls->line);
    uint32_t       max_chunk = bufferpoolGetLargeBufferSize(pool);
    if (max_chunk == 0)
    {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }

    uint32_t       rem = (uint32_t) len;
    const uint8_t *ptr = data;
    while (rem > 0)
    {
        uint32_t chunk = min(rem, max_chunk);
        sbuf_t  *buf   = httpDataBuffer(pool, chunk);
        sbufSetLength(buf, chunk);
        sbufWriteLarge(buf, ptr, chunk);

        if (ts->websocket_enabled)
        {
            bufferstreamPush(&ls->in_stream, buf);
        }
        else
        {
            contextqueuePush(&ls->events_down, contextCreatePayload(ls->line, buf));
        }
        ptr += chunk;
        rem -= chunk;
    }

    return 0;
}

static int httpclientOnFrameRecvCallback(nghttp2_session *session, const nghttp2_frame *frame, void *userdata)
{
    discard session;

    if (userdata == NULL)
    {
        return 0;
    }

    httpclient_lstate_t *ls = (httpclient_lstate_t *) userdata;

    if (frame->hd.type == NGHTTP2_GOAWAY && frame->goaway.error_code != NGHTTP2_NO_ERROR)
    {
        httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
        ls->h2_error_goaway     = ts->stay_alive;
    }

    if (isResponseHeaderBlock(ls, frame))
    {
        if (ls->h2_stream_id == 0)
            ls->h2_stream_id = frame->hd.stream_id;

        const httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
        if (ts->websocket_enabled)
        {
            if (ls->websocket_h2_status_code >= 100 && ls->websocket_h2_status_code < 200)
            {
                ls->websocket_h2_status_code      = 0;
                ls->websocket_h2_status_seen      = false;
                ls->websocket_h2_protocol_seen    = false;
                ls->websocket_h2_protocol_matches = false;
                ls->websocket_h2_protocol_length  = 0;
                ls->websocket_h2_extensions_seen  = false;
                return 0;
            }
            const bool protocol_ok = ts->websocket_subprotocol != NULL ? ls->websocket_h2_protocol_matches
                                                                       : ! ls->websocket_h2_protocol_seen;
            ls->websocket_active = ls->websocket_h2_status_seen && ls->websocket_h2_status_code == 200 && protocol_ok &&
                                   ! ls->websocket_h2_extensions_seen;
        }
        ls->h2_headers_received = true;
    }

    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0 && frame->hd.stream_id == ls->h2_stream_id)
    {
        ls->response_complete = true;
    }

    return 0;
}

static int httpclientOnStreamClosedCallback(nghttp2_session *session, int32_t stream_id, uint32_t error_code,
                                            void *userdata)
{
    discard session;

    if (userdata == NULL)
    {
        return 0;
    }

    httpclient_lstate_t *ls = (httpclient_lstate_t *) userdata;

    if (stream_id == ls->h2_stream_id)
    {
        /* RFC 9113 section 8.1 lets a peer stop an outstanding upload with
         * NO_ERROR after its final response. Preserve the decoded reply even
         * when its END_STREAM and the reset are in the same receive batch. */
        ls->h2_completed_response_reset =
            error_code == NGHTTP2_NO_ERROR && ls->response_complete && ! ls->h2_end_stream_emitted;
        ls->h2_stream_failed = error_code != NGHTTP2_NO_ERROR || ! ls->h2_end_stream_emitted || ! ls->response_complete;
    }

    return 0;
}

static int httpclientOnFrameSendCallback(nghttp2_session *session, const nghttp2_frame *frame, void *userdata)
{
    discard session;

    if (userdata == NULL || frame == NULL)
    {
        return 0;
    }

    httpclient_lstate_t *ls = (httpclient_lstate_t *) userdata;
    if (frame->hd.type == NGHTTP2_HEADERS && frame->hd.stream_id == ls->h2_stream_id)
    {
        ls->h2_request_headers_sent = true;
    }
    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) &&
        frame->hd.stream_id == ls->h2_stream_id && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0)
        ls->h2_end_stream_emitted = true;
    if (h2DataOnFrameSent(&ls->h2_data, frame, ls->h2_stream_id) &&
        httpclientSubmitNextHttp2Data(ls).status == H2_DATA_FAILED)
    {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }

    return 0;
}

void httpclientTransportInitializeHttp2Callbacks(nghttp2_session_callbacks *callbacks)
{
    nghttp2_session_callbacks_set_on_header_callback(callbacks, httpclientOnHeaderCallback);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, httpclientOnDataChunkRecvCallback);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, httpclientOnFrameRecvCallback);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, httpclientOnStreamClosedCallback);
    nghttp2_session_callbacks_set_on_frame_send_callback(callbacks, httpclientOnFrameSendCallback);
}

static bool httpclientSkipHttp2Header(const char *name, bool websocket)
{
    return httpclientShouldSkipExtraHeader(name, false, websocket);
}

bool httpclientBuildHttp2Headers(httpclient_tstate_t *ts)
{
    const bool       ws       = ts->websocket_enabled;
    const bool       has_type = ts->content_type != kContentTypeNone && ts->content_type != kContentTypeUndefined;
    const h2_field_t fields[] = {{":method", ws ? "CONNECT" : ts->method},
                                 {":protocol", ws ? "websocket" : NULL},
                                 {":path", ts->path},
                                 {":scheme", ts->scheme},
                                 {":authority", ts->authority},
                                 {"sec-websocket-version", ws ? "13" : NULL},
                                 {"user-agent", ts->user_agent},
                                 {"accept", cJSON_GetStringValue(cJSON_GetObjectItem(ts->headers, "Accept"))},
                                 {"origin", ts->websocket_origin},
                                 {"sec-websocket-protocol", ts->websocket_subprotocol},
                                 {"sec-websocket-extensions", ts->websocket_extensions},
                                 {"content-type", ! ws && has_type ? httpContentTypeStr(ts->content_type) : NULL}};
    return h2BuildHeaders(&ts->h2_headers, fields, ARRAY_SIZE(fields), ts->headers, httpclientSkipHttp2Header, ws);
}

static bool httpclientSubmitHttp2RequestHeaders(httpclient_tstate_t *ts, httpclient_lstate_t *ls,
                                                int32_t *stream_id_out)
{
    assert(ts != NULL && ls != NULL && stream_id_out != NULL);

    const h2_headers_t *headers = &ts->h2_headers;
    int32_t             stream_id =
        nghttp2_submit_headers(ls->session, NGHTTP2_FLAG_END_HEADERS, -1, NULL, headers->fields, headers->count, NULL);
    if (stream_id <= 0)
    {
        LOGE("HttpClient: nghttp2_submit_headers failed");
        return false;
    }

    *stream_id_out = stream_id;
    return true;
}

static bool httpclientTransportMaybeSubmitWebSocketHttp2Request(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    httpclient_tstate_t *ts = tunnelGetState(t);

    if (! ts->websocket_enabled || ls->session == NULL || ls->websocket_h2_request_submitted)
    {
        return true;
    }

    if (nghttp2_session_get_remote_settings(ls->session, NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL) != 1)
    {
        return true;
    }

    int32_t stream_id = 0;
    if (! httpclientSubmitHttp2RequestHeaders(ts, ls, &stream_id))
    {
        return false;
    }

    ls->h2_stream_id                   = stream_id;
    ls->websocket_h2_request_submitted = true;
    ls->runtime_proto                  = kHttpClientRuntimeHttp2;

    if (ts->verbose)
    {
        LOGD("HttpClient: submitted websocket HTTP/2 extended CONNECT stream_id=%d authority_bytes=%zu path_bytes=%zu",
             stream_id,
             httpclientLogTextBytes(ts->authority),
             httpclientLogTextBytes(ts->path));
    }

    return sendNghttp2Outbound(t, l, ls);
}

bool httpclientTransportEnsureHttp2Session(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->session != NULL)
    {
        return httpclientTransportMaybeSubmitWebSocketHttp2Request(t, l, ls);
    }

    httpclient_tstate_t *ts = tunnelGetState(t);

    if (nghttp2_session_client_new3(&ls->session, ts->cbs, ls, ts->ngoptions, NULL) != 0)
    {
        LOGE("HttpClient: nghttp2_session_client_new3 failed");
        return false;
    }

    nghttp2_settings_entry settings[kHttpClientHttp2SettingsMaxCount];
    size_t                 settings_count = httpclientBuildHttp2Settings(ts, settings);

    if (nghttp2_submit_settings(ls->session, NGHTTP2_FLAG_NONE, settings, settings_count) != 0)
    {
        LOGE("HttpClient: nghttp2_submit_settings failed");
        return false;
    }

    ls->runtime_proto = kHttpClientRuntimeHttp2;

    sbuf_t *startup = httpclientCollectHttp2Startup(l, ls);
    if (startup == NULL)
    {
        return false;
    }

    if (ts->websocket_enabled)
    {
        if (ts->verbose)
        {
            LOGD("HttpClient: HTTP/2 session ready, waiting for peer SETTINGS_ENABLE_CONNECT_PROTOCOL before websocket "
                 "CONNECT");
        }
        return httpclientSendHttp2Startup(t, l, ls, startup);
    }

    int32_t stream_id = 0;
    if (! httpclientSubmitHttp2RequestHeaders(ts, ls, &stream_id))
    {
        lineReuseBuffer(l, startup);
        return false;
    }

    ls->h2_stream_id = stream_id;
    if (ts->verbose)
    {
        LOGD("HttpClient: submitted HTTP/2 request stream_id=%d method_bytes=%zu path_bytes=%zu",
             stream_id,
             httpclientLogTextBytes(ts->method),
             httpclientLogTextBytes(ts->path));
    }
    return httpclientSendHttp2Startup(t, l, ls, startup);
}

bool httpclientTransportHandleUpgradeAccepted(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    httpclient_tstate_t *ts = tunnelGetState(t);

    if (ts->upgrade_settings_payload == NULL || ts->upgrade_settings_payload_len == 0)
    {
        LOGE("HttpClient: upgrade settings payload is missing");
        return false;
    }

    if (ls->session == NULL)
    {
        if (nghttp2_session_client_new3(&ls->session, ts->cbs, ls, ts->ngoptions, NULL) != 0)
        {
            LOGE("HttpClient: nghttp2_session_client_new3 failed");
            return false;
        }
    }

    int head_request = (ts->method_enum == kHttpHead) ? 1 : 0;
    if (nghttp2_session_upgrade2(
            ls->session, ts->upgrade_settings_payload, ts->upgrade_settings_payload_len, head_request, ls) != 0)
    {
        LOGE("HttpClient: nghttp2_session_upgrade2 failed");
        return false;
    }

    sbuf_t *startup = httpclientCollectHttp2Startup(l, ls);
    if (startup == NULL)
    {
        return false;
    }

    if (nghttp2_submit_rst_stream(ls->session, NGHTTP2_FLAG_NONE, 1, NGHTTP2_CANCEL) != 0)
    {
        LOGE("HttpClient: failed to cancel h2c upgrade stream 1");
        lineReuseBuffer(l, startup);
        return false;
    }

    int32_t stream_id = 0;
    if (! httpclientSubmitHttp2RequestHeaders(ts, ls, &stream_id))
    {
        lineReuseBuffer(l, startup);
        return false;
    }

    ls->h2_stream_id  = stream_id;
    ls->runtime_proto = kHttpClientRuntimeHttp2;

    if (ts->verbose)
    {
        LOGD("HttpClient: accepted h2c upgrade and submitted HTTP/2 tunnel stream_id=%d", stream_id);
    }

    return httpclientSendHttp2Startup(t, l, ls, startup);
}

bool httpclientTransportSendHttp2DataFrame(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *payload,
                                           bool end_stream)
{
    if (UNLIKELY(! httpclientCanSendUpstream(ls)))
    {
        if (payload != NULL)
        {
            lineReuseBuffer(l, payload);
        }
        return false;
    }

    if (ls->h2_stream_id <= 0)
    {
        if (payload != NULL)
        {
            return httpclientQueuePendingUp(l, ls, payload);
        }
        return true;
    }

    const size_t payload_len = (payload == NULL) ? 0 : sbufGetLength(payload);

    if (payload_len == 0 && payload != NULL && ! end_stream)
    {
        lineReuseBuffer(l, payload);
        return true;
    }

    if (httpclientVerboseEnabled(t))
    {
        LOGD("HttpClient: queueing HTTP/2 DATA stream_id=%d payload_len=%zu end_stream=%s",
             ls->h2_stream_id,
             payload_len,
             boolToTrueFalse(end_stream));
    }

    if (end_stream && payload == NULL)
    {
        if (h2DataEndOnLastPayload(&ls->h2_data))
            return sendNghttp2Outbound(t, l, ls);

        /* All payload has already been serialized. nghttp2 defers even an
         * empty DATA provider at zero credit. Empty trailers end the request
         * without consuming either window or bypassing session accounting. */
        if (nghttp2_session_get_remote_window_size(ls->session) <= 0 ||
            nghttp2_session_get_stream_remote_window_size(ls->session, ls->h2_stream_id) <= 0)
        {
            if (nghttp2_submit_trailer(ls->session, ls->h2_stream_id, NULL, 0) != 0)
                return false;
            return sendNghttp2Outbound(t, l, ls);
        }
    }

    if (! h2DataTryAppend(&ls->h2_data, payload, end_stream))
    {
        lineReuseBuffer(l, payload);
        LOGW("HttpClient: HTTP/2 upload backlog limit exceeded");
        return false;
    }
    return sendNghttp2Outbound(t, l, ls);
}

static bool drainDownEvents(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    while (contextqueueLen(&ls->events_down) > 0)
    {
        context_t *ctx     = contextqueuePop(&ls->events_down);
        sbuf_t    *payload = ctx->payload;
        contextDropPayload(ctx);
        contextDestroy(ctx);
        if (! httpclientForwardDownstreamPayload(t, l, ls, payload))
            return false;
    }
    return true;
}

static bool httpclientTransportDrainHttp2Received(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->h2_stream_failed)
    {
        if (ls->h2_completed_response_reset)
            discard drainDownEvents(t, l, ls);
        return false;
    }
    if (! httpclientTransportMaybeSubmitWebSocketHttp2Request(t, l, ls))
    {
        return false;
    }

    if (! sendNghttp2Outbound(t, l, ls))
    {
        return false;
    }

    httpclient_tstate_t *ts = tunnelGetState(t);
    if (! ts->websocket_enabled)
    {
        if (! drainDownEvents(t, l, ls))
        {
            return false;
        }
    }

    if (ts->websocket_enabled && ls->websocket_h2_request_submitted && ls->h2_headers_received &&
        ! ls->websocket_active)
    {
        LOGE("HttpClient: websocket HTTP/2 handshake failed status_seen=%s status=%d protocol_seen=%s "
             "protocol_bytes=%zu "
             "extensions_seen=%s",
             boolToTrueFalse(ls->websocket_h2_status_seen),
             ls->websocket_h2_status_code,
             boolToTrueFalse(ls->websocket_h2_protocol_seen),
             ls->websocket_h2_protocol_length,
             boolToTrueFalse(ls->websocket_h2_extensions_seen));
        return false;
    }

    if (ts->websocket_enabled && ls->websocket_active)
    {
        if (ts->verbose)
        {
            LOGD("HttpClient: websocket HTTP/2 handshake accepted stream_id=%d protocol_bytes=%zu",
                 ls->h2_stream_id,
                 ls->websocket_h2_protocol_length);
        }
        if (! httpclientTransportDrainWebSocketDown(t, l, ls))
        {
            return false;
        }
    }

    return true;
}

bool httpclientTransportFeedHttp2Input(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    uint32_t       len  = sbufGetLength(buf);
    const uint8_t *ptr  = sbufGetRawPtr(buf);

    while (len > 0)
    {
        size_t        feed_len = min((size_t) len, (size_t) kHttpClientNghttp2RecvChunkBytes);
        nghttp2_ssize ret      = nghttp2_session_mem_recv2(ls->session, ptr, feed_len);
        if (ret < 0)
        {
            LOGE("HttpClient: nghttp2_session_mem_recv2 failed (%zd)", ret);
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        if (ret == 0)
        {
            LOGE("HttpClient: nghttp2_session_mem_recv2 consumed 0 bytes");
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        if ((size_t) ret > feed_len)
        {
            LOGE("HttpClient: nghttp2_session_mem_recv2 consumed beyond feed size (%zd > %zu)", ret, feed_len);
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        ptr += (size_t) ret;
        len -= (uint32_t) ret;
        /* Drain decoded events outside nghttp2. Even after WebSocket Close,
         * a later slice may contain WINDOW_UPDATE for the pending reply. */
        if (! httpclientTransportDrainHttp2Received(t, l, ls))
        {
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }
    }

    bufferpoolReuseBuffer(pool, buf);
    return true;
}
