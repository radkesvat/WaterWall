#include "transport.h"

#include "http_base64.h"
#include "loggers/network_logger.h"

enum
{
    kHttpServerNghttp2RecvChunkBytes = 16U * 1024U
};

static int httpserverOnHeaderCallback(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name,
                                      size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                                      void *userdata);
static int httpserverOnDataChunkRecvCallback(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                                             const uint8_t *data, size_t len, void *userdata);
static int httpserverOnFrameRecvCallback(nghttp2_session *session, const nghttp2_frame *frame, void *userdata);
static int httpserverOnStreamClosedCallback(nghttp2_session *session, int32_t stream_id, uint32_t error_code,
                                            void *userdata);
static int httpserverOnFrameSendCallback(nghttp2_session *session, const nghttp2_frame *frame, void *userdata);
static h2_data_result_t httpserverSubmitNextHttp2Data(httpserver_lstate_t *ls);

static void releaseHttp2Source(void *userdata)
{
    httpserver_lstate_t *ls = userdata;
    tunnel_t            *t  = ls->tunnel;
    if (! lineCanStartWork(ls->line, t) || ls->h2_output.waiting || ls->next_finished ||
        h2DataPendingBytes(&ls->h2_data) >= kHttpServerHttp2ResumeDataBytes)
        return;
    line_t *target = httpserverUpstreamTargetLine(ls, ls->line);
    if (target != ls->line && ! lineCanStartWork(target, t))
        return;
    ls->source_paused = false;
    if (! ls->prev_paused)
        tunnelNextUpstreamResume(t, target);
}

/* DATA leaving the provider can still be queued on the wire. Keep its
 * producer paused until transport feedback and service loss settle. */
static bool httpserverRefreshHttp2SourcePressure(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->next_finished)
        return true;
    const size_t pending = h2DataPendingBytes(&ls->h2_data);
    if (! ls->source_paused && pending > kHttpServerHttp2PauseDataBytes)
    {
        ls->source_paused = true;
        if (! ls->prev_paused)
            tunnelNextUpstreamPause(t, httpserverUpstreamTargetLine(ls, l));
    }
    else if (ls->source_paused && ! ls->h2_output.waiting && pending < kHttpServerHttp2ResumeDataBytes)
        return tunnelAfterLinkedFeedback(l, ls->service_line, &ls->source_resume, releaseHttp2Source, ls);
    return true;
}

static bool sendNghttp2OutboundFrames(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (UNLIKELY(! httpserverCanSendDownstream(ls)))
    {
        return false;
    }

    if (httpserverSubmitNextHttp2Data(ls).status == H2_DATA_FAILED)
    {
        return false;
    }

    size_t   written = 0;
    unsigned frames  = 0;
    while (true)
    {
        if (! httpserverCloseDrainAllowed(ls))
        {
            return false;
        }
        if (ls->h2_output.waiting)
            return true;
        if (ls->prev_paused || tunnelDeliveryPending(l, false) || written >= kTunnelPayloadHandoffBytes || frames >= 64)
            return h2OutputWait(&ls->h2_output, l, false, ls->prev_paused, httpserverResumeHttp2, ls);
        const uint8_t *data = NULL;
        nghttp2_ssize  len  = nghttp2_session_mem_send2(ls->session, &data);

        if (len < 0)
        {
            LOGE("HttpServer: nghttp2_session_mem_send2 failed");
            return false;
        }

        if (len == 0)
        {
            h2_data_result_t result = httpserverSubmitNextHttp2Data(ls);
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
            LOGE("HttpServer: outgoing HTTP/2 frame exceeds buffer limits");
            return false;
        }

        written += (size_t) len;
        ++frames;
        if (! httpserverSendBytesDown(t, l, data, (uint32_t) len))
            return false;
    }

    return true;
}

bool httpserverSendNghttp2Outbound(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    /* The wire traversal serializes nghttp2 spans. A detached service
     * transfers the final send to the independent close turn. */
    if (ls->split_close == kHttpServerSplitCloseResponse)
        return true;
    return sendNghttp2OutboundFrames(t, l, ls) && httpserverRefreshHttp2SourcePressure(t, l, ls);
}

void httpserverResumeHttp2(void *userdata)
{
    httpserver_lstate_t *ls = userdata;
    tunnel_t            *t  = ls->tunnel;
    line_t              *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    ls->h2_output.waiting = false;
    if (! httpserverSendNghttp2Outbound(t, l, ls))
        httpserverTransportCloseBothDirections(t, l, ls);
    else if (ls->next_finished && ls->h2_end_stream_emitted && ls->split_close == kHttpServerSplitCloseNone)
        discard httpserverFinishResponse(t, l);
}

static h2_data_result_t httpserverSubmitNextHttp2Data(httpserver_lstate_t *ls)
{
    h2_data_result_t result = h2DataTrySubmit(&ls->h2_data, ls->session, ls->h2_stream_id);
    if (result.status == H2_DATA_FAILED)
    {
        LOGE("HttpServer: nghttp2_submit_data failed stream_id=%d rc=%d", ls->h2_stream_id, result.nghttp2_error);
    }
    return result;
}

void httpserverTransportInitializeHttp2Callbacks(nghttp2_session_callbacks *callbacks)
{
    assert(callbacks != NULL);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, httpserverOnHeaderCallback);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, httpserverOnDataChunkRecvCallback);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, httpserverOnFrameRecvCallback);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, httpserverOnStreamClosedCallback);
    nghttp2_session_callbacks_set_on_frame_send_callback(callbacks, httpserverOnFrameSendCallback);
}

static bool httpserverTransportEnsureHttp2SessionInternal(tunnel_t *t, line_t *l, httpserver_lstate_t *ls,
                                                          bool flush_outbound)
{
    if (ls->session != NULL)
    {
        ls->runtime_proto = kHttpServerRuntimeHttp2;
        return flush_outbound ? httpserverSendNghttp2Outbound(t, l, ls) : true;
    }

    httpserver_tstate_t *ts = tunnelGetState(t);

    if (nghttp2_session_server_new3(&ls->session, ts->cbs, ls, ts->ngoptions, NULL) != 0)
    {
        LOGE("HttpServer: nghttp2_session_server_new3 failed");
        return false;
    }

    nghttp2_settings_entry settings[] = {{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 1},
                                         {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, ts->h2_limits.stream_window},
                                         {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, (uint32_t) kHttpServerHttp2FrameBytes},
                                         {NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, ts->websocket_enabled ? 1U : 0U}};

    if (nghttp2_submit_settings(ls->session, NGHTTP2_FLAG_NONE, settings, ARRAY_SIZE(settings)) != 0)
    {
        LOGE("HttpServer: nghttp2_submit_settings failed");
        return false;
    }

    /* SETTINGS grants stream credit only. Both levels must allow the
     * upload before we send initial output, including after h2c upgrade. */
    if (nghttp2_session_set_local_window_size(ls->session, NGHTTP2_FLAG_NONE, 0, ts->h2_limits.connection_window) != 0)
    {
        LOGE("HttpServer: failed to set HTTP/2 connection window");
        return false;
    }

    ls->runtime_proto = kHttpServerRuntimeHttp2;

    if (ts->verbose)
    {
        LOGD("HttpServer: initialized HTTP/2 server session websocket=%s flush-outbound=%s",
             boolToTrueFalse(ts->websocket_enabled),
             boolToTrueFalse(flush_outbound));
    }

    return flush_outbound ? httpserverSendNghttp2Outbound(t, l, ls) : true;
}

static bool validateWebSocketHttp2Request(const httpserver_tstate_t *ts, const httpserver_lstate_t *ls)
{
    if (! ls->websocket_h2_method_seen || ! ls->websocket_h2_protocol_seen || ! ls->h2_path_matches ||
        ! ls->websocket_h2_authority_seen || ! ls->websocket_h2_version_seen)
    {
        return false;
    }

    if (! stringAsciiCaseEquals(ls->websocket_h2_method, "CONNECT") ||
        ! stringAsciiCaseEquals(ls->websocket_h2_protocol, "websocket") ||
        ! httpserverAuthorityMatchesExpectedHost(ts->expected_host, ls->websocket_h2_authority) ||
        stringCompare(ls->websocket_h2_version, "13") != 0)
    {
        return false;
    }

    if (ts->websocket_origin != NULL &&
        (! ls->websocket_h2_origin_seen || ! stringAsciiCaseEquals(ts->websocket_origin, ls->websocket_h2_origin)))
    {
        return false;
    }

    if (ts->websocket_subprotocol != NULL &&
        (! ls->websocket_h2_subprotocol_seen ||
         ! stringAsciiCaseContainsToken(ls->websocket_h2_subprotocol, ts->websocket_subprotocol)))
    {
        return false;
    }

    return true;
}

static bool validateHttp2Request(const httpserver_tstate_t *ts, const httpserver_lstate_t *ls)
{
    if (ts->expected_method != NULL && ts->expected_method[0] != '\0' &&
        (! ls->websocket_h2_method_seen || ! stringAsciiCaseEquals(ts->expected_method, ls->websocket_h2_method)))
    {
        const char *method = ls->websocket_h2_method_seen ? ls->websocket_h2_method : NULL;
        LOGW("HttpServer: HTTP/2 method mismatch, expected=%s got=%s (expected_bytes=%zu, got_bytes=%zu)",
             httpserverLogMethod(ts->expected_method),
             httpserverLogMethod(method),
             httpserverLogTextBytes(ts->expected_method),
             httpserverLogTextBytes(method));
        return false;
    }

    if (ts->expected_path != NULL && ts->expected_path[0] != '\0' && ! ls->h2_path_matches)
    {
        LOGW("HttpServer: HTTP/2 path mismatch, expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_path),
             ls->h2_path_length);
        return false;
    }

    if (! httpserverAuthorityMatchesExpectedHost(ts->expected_host,
                                                 ls->websocket_h2_authority_seen ? ls->websocket_h2_authority : ""))
    {
        LOGW("HttpServer: HTTP/2 authority mismatch, expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_host),
             httpserverLogTextBytes(ls->websocket_h2_authority_seen ? ls->websocket_h2_authority : NULL));
        return false;
    }

    return true;
}

static int httpserverOnHeaderCallback(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name,
                                      size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                                      void *userdata)
{
    discard session;
    discard flags;

    if (userdata == NULL)
    {
        return 0;
    }

    httpserver_lstate_t *ls = (httpserver_lstate_t *) userdata;

    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST)
    {
        return 0;
    }

    if (ls->h2_stream_id != 0 && frame->hd.stream_id != ls->h2_stream_id)
    {
        nghttp2_submit_rst_stream(ls->session, NGHTTP2_FLAG_NONE, frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
        return 0;
    }

    if (name == NULL || value == NULL)
    {
        return 0;
    }

    if (namelen == 7 && memoryCompare(name, ":method", 7) == 0)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_method) - 1U);
        memoryCopy(ls->websocket_h2_method, value, copy_len);
        ls->websocket_h2_method[copy_len] = '\0';
        ls->websocket_h2_method_seen      = true;
    }
    else if (namelen == 9 && memoryCompare(name, ":protocol", 9) == 0)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_protocol) - 1U);
        memoryCopy(ls->websocket_h2_protocol, value, copy_len);
        ls->websocket_h2_protocol[copy_len] = '\0';
        ls->websocket_h2_protocol_seen      = true;
    }
    else if (namelen == 5 && memoryCompare(name, ":path", 5) == 0)
    {
        /* nghttp2 owns this span. Compare it in full while the callback has it. */
        const httpserver_tstate_t *ts = tunnelGetState(ls->tunnel);
        ls->h2_path_length            = valuelen;
        ls->h2_path_matches           = ts->expected_path != NULL && strlen(ts->expected_path) == valuelen &&
                              memoryCompare(ts->expected_path, value, valuelen) == 0;
    }
    else if (namelen == 10 && memoryCompare(name, ":authority", 10) == 0)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_authority) - 1U);
        memoryCopy(ls->websocket_h2_authority, value, copy_len);
        ls->websocket_h2_authority[copy_len] = '\0';
        ls->websocket_h2_authority_seen      = true;
    }
    else if (namelen == 4 && memoryCompare(name, "host", 4) == 0 && ! ls->websocket_h2_authority_seen)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_authority) - 1U);
        memoryCopy(ls->websocket_h2_authority, value, copy_len);
        ls->websocket_h2_authority[copy_len] = '\0';
        ls->websocket_h2_authority_seen      = true;
    }
    else if (namelen == 21 && memoryCompare(name, "sec-websocket-version", 21) == 0)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_version) - 1U);
        memoryCopy(ls->websocket_h2_version, value, copy_len);
        ls->websocket_h2_version[copy_len] = '\0';
        ls->websocket_h2_version_seen      = true;
    }
    else if (namelen == 22 && memoryCompare(name, "sec-websocket-protocol", 22) == 0)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_subprotocol) - 1U);
        memoryCopy(ls->websocket_h2_subprotocol, value, copy_len);
        ls->websocket_h2_subprotocol[copy_len] = '\0';
        ls->websocket_h2_subprotocol_seen      = true;
    }
    else if (namelen == 6 && memoryCompare(name, "origin", 6) == 0)
    {
        size_t copy_len = min(valuelen, sizeof(ls->websocket_h2_origin) - 1U);
        memoryCopy(ls->websocket_h2_origin, value, copy_len);
        ls->websocket_h2_origin[copy_len] = '\0';
        ls->websocket_h2_origin_seen      = true;
    }

    return 0;
}

static int httpserverOnDataChunkRecvCallback(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                                             const uint8_t *data, size_t len, void *userdata)
{
    discard session;
    discard flags;

    if (userdata == NULL || len == 0)
    {
        return 0;
    }

    httpserver_lstate_t *ls = (httpserver_lstate_t *) userdata;

    if (ls->next_finished || ls->h2_request_rejected || (ls->h2_stream_id != 0 && stream_id != ls->h2_stream_id))
    {
        return 0;
    }

    httpserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (ts->verbose)
    {
        LOGD("HttpServer: received HTTP/2 DATA stream_id=%d payload_len=%zu flags=0x%02x", stream_id, len, flags);
    }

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
            contextqueuePush(&ls->events_up, contextCreatePayload(ls->line, buf));
        }
        ptr += chunk;
        rem -= chunk;
    }

    return 0;
}

static int httpserverOnFrameRecvCallback(nghttp2_session *session, const nghttp2_frame *frame, void *userdata)
{
    discard session;

    if (userdata == NULL)
    {
        return 0;
    }

    httpserver_lstate_t *ls = (httpserver_lstate_t *) userdata;

    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST)
    {
        if (ls->h2_stream_id == 0)
        {
            ls->h2_stream_id = frame->hd.stream_id;
        }
        else if (frame->hd.stream_id != ls->h2_stream_id)
        {
            nghttp2_submit_rst_stream(ls->session, NGHTTP2_FLAG_NONE, frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
            return 0;
        }

        httpserver_tstate_t *ts = tunnelGetState(ls->tunnel);
        if (ts->verbose)
        {
            LOGD("HttpServer: received HTTP/2 request headers stream_id=%d flags=0x%02x",
                 frame->hd.stream_id,
                 frame->hd.flags);
        }
        if (ts->websocket_enabled)
        {
            ls->websocket_active = validateWebSocketHttp2Request(ts, ls);
            if (ls->websocket_active && ts->verbose)
            {
                LOGD("HttpServer: websocket HTTP/2 handshake accepted stream_id=%d authority_bytes=%zu path_bytes=%zu "
                     "protocol_bytes=%zu",
                     ls->h2_stream_id,
                     httpserverLogTextBytes(ls->websocket_h2_authority),
                     ls->h2_path_length,
                     httpserverLogTextBytes(ls->websocket_h2_subprotocol_seen ? ls->websocket_h2_subprotocol : NULL));
            }
        }
        else if (! validateHttp2Request(ts, ls))
        {
            ls->h2_request_rejected = true;
            nghttp2_submit_rst_stream(ls->session, NGHTTP2_FLAG_NONE, frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
            return 0;
        }
    }

    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) && frame->hd.stream_id > 0 &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) == NGHTTP2_FLAG_END_STREAM &&
        frame->hd.stream_id == ls->h2_stream_id)
    {
        httpserver_tstate_t *ts = tunnelGetState(ls->tunnel);
        if (ts->verbose)
        {
            LOGD("HttpServer: received HTTP/2 END_STREAM stream_id=%d websocket=%s",
                 frame->hd.stream_id,
                 boolToTrueFalse(ts->websocket_enabled));
        }
        ls->h2_request_finished = true;
    }

    return 0;
}

static int httpserverOnStreamClosedCallback(nghttp2_session *session, int32_t stream_id, uint32_t error_code,
                                            void *userdata)
{
    discard session;
    discard error_code;

    if (userdata == NULL)
    {
        return 0;
    }

    httpserver_lstate_t *ls = (httpserver_lstate_t *) userdata;

    if (stream_id == ls->h2_stream_id)
    {
        ls->h2_request_finished = true;
        ls->h2_stream_closed    = true;
    }

    return 0;
}

static int httpserverOnFrameSendCallback(nghttp2_session *session, const nghttp2_frame *frame, void *userdata)
{
    discard session;

    if (userdata == NULL || frame == NULL || (frame->hd.type != NGHTTP2_DATA && frame->hd.type != NGHTTP2_HEADERS))
    {
        return 0;
    }

    httpserver_lstate_t *ls = (httpserver_lstate_t *) userdata;
    if (frame->hd.type == NGHTTP2_DATA && h2DataOnFrameSent(&ls->h2_data, frame, ls->h2_stream_id) &&
        httpserverSubmitNextHttp2Data(ls).status == H2_DATA_FAILED)
    {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    if ((frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0 && frame->hd.stream_id == ls->h2_stream_id)
    {
        ls->h2_end_stream_emitted = true;
    }

    return 0;
}

bool httpserverTransportEnsureHttp2Session(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    return httpserverTransportEnsureHttp2SessionInternal(t, l, ls, true);
}

bool httpserverTransportPrepareHttp2Session(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    return httpserverTransportEnsureHttp2SessionInternal(t, l, ls, false);
}

bool httpserverPrepareH2c(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, const char *h2_settings_value)
{
    uint8_t settings_payload[256];
    size_t  settings_len = 0;

    if (! httpserverBase64UrlDecodeCompat(h2_settings_value, settings_payload, sizeof(settings_payload), &settings_len))
    {
        LOGE("HttpServer: invalid HTTP2-Settings header");
        return false;
    }

    if (settings_len == 0)
    {
        LOGE("HttpServer: empty HTTP2-Settings header");
        return false;
    }

    if (! httpserverTransportPrepareHttp2Session(t, l, ls))
    {
        return false;
    }

    if (nghttp2_session_upgrade2(ls->session, settings_payload, settings_len, 0, NULL) != 0)
    {
        LOGE("HttpServer: nghttp2_session_upgrade2 failed");
        return false;
    }

    ls->h2_stream_id  = 0;
    ls->runtime_proto = kHttpServerRuntimeHttp2;

    return true;
}

bool httpserverBuildHttp2Headers(httpserver_tstate_t *ts)
{
    const bool ws       = ts->websocket_enabled;
    const bool has_type = ts->content_type != kContentTypeNone && ts->content_type != kContentTypeUndefined;
    snprintf(ts->h2_status, sizeof(ts->h2_status), "%d", ws ? 200 : ts->status_code);
    const h2_field_t fields[] = {{":status", ts->h2_status},
                                 {"content-type", ! ws && has_type ? httpContentTypeStr(ts->content_type) : NULL},
                                 {"sec-websocket-protocol", ts->websocket_subprotocol}};
    return h2BuildHeaders(
        &ts->h2_headers, fields, ARRAY_SIZE(fields), ts->headers, httpserverShouldSkipExtraHeader, ws);
}

bool httpserverTransportSubmitHttp2ResponseHeaders(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, bool end_stream)
{
    httpserver_tstate_t *ts = tunnelGetState(t);

    if (ls->h2_stream_id <= 0)
    {
        return false;
    }

    if (ts->verbose)
    {
        LOGD("HttpServer: sending HTTP/2 response headers stream_id=%d status=%s websocket=%s end_stream=%s",
             ls->h2_stream_id,
             ts->h2_status,
             boolToTrueFalse(ts->websocket_enabled),
             boolToTrueFalse(end_stream));
    }

    uint8_t flags = NGHTTP2_FLAG_END_HEADERS;
    if (end_stream)
    {
        flags |= NGHTTP2_FLAG_END_STREAM;
    }

    const h2_headers_t *headers = &ts->h2_headers;
    if (nghttp2_submit_headers(ls->session, flags, ls->h2_stream_id, NULL, headers->fields, headers->count, NULL) != 0)
    {
        LOGE("HttpServer: nghttp2_submit_headers failed");
        return false;
    }

    ls->h2_response_headers_sent = true;

    return httpserverSendNghttp2Outbound(t, l, ls);
}

bool httpserverTransportSendHttp2DataFrame(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload,
                                           bool end_stream)
{
    if (UNLIKELY(! httpserverCanSendDownstream(ls)))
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
            return httpserverTransportQueuePendingDown(l, ls, payload);
        }
        return true;
    }

    const size_t payload_len = (payload == NULL) ? 0 : sbufGetLength(payload);

    if (payload_len == 0 && payload != NULL && ! end_stream)
    {
        lineReuseBuffer(l, payload);
        return true;
    }

    if (httpserverVerboseEnabled(t))
    {
        LOGD("HttpServer: queueing HTTP/2 DATA stream_id=%d payload_len=%zu end_stream=%s",
             ls->h2_stream_id,
             payload_len,
             boolToTrueFalse(end_stream));
    }

    if (! h2DataTryAppend(&ls->h2_data, payload, end_stream))
    {
        lineReuseBuffer(l, payload);
        LOGW("HttpServer: HTTP/2 response backlog limit exceeded");
        return false;
    }
    return httpserverSendNghttp2Outbound(t, l, ls);
}

static bool drainUpEvents(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    while (contextqueueLen(&ls->events_up) > 0)
    {
        context_t *ctx = contextqueuePop(&ls->events_up);

        if (ls->next_finished)
        {
            contextDestroy(ctx);
            continue;
        }

        contextSwitchLine(ctx, httpserverUpstreamTargetLine(ls, l));
        contextApplyOnNextTunnelU(ctx, t);
        contextDestroy(ctx);
        if (! httpserverLinestateIsActive(ls))
            return false;
    }

    return true;
}

static bool httpserverTransportDrainHttp2Received(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    httpserver_tstate_t *ts = tunnelGetState(t);

    if (! httpserverSendNghttp2Outbound(t, l, ls))
    {
        return false;
    }

    /* A canceled stream cannot emit the queued final DATA. Retire outside
     * nghttp2's callback instead of waiting for an impossible END_STREAM. */
    if (ls->h2_request_rejected || (ls->h2_stream_closed && ! ls->h2_end_stream_emitted))
    {
        return false;
    }

    if (ts->websocket_enabled)
    {
        if (ls->h2_stream_id > 0 && ! ls->websocket_active)
        {
            LOGE("HttpServer: websocket HTTP/2 handshake failed method_bytes=%zu protocol_bytes=%zu path_bytes=%zu "
                 "authority_bytes=%zu version_bytes=%zu "
                 "origin_bytes=%zu subprotocol_bytes=%zu",
                 httpserverLogTextBytes(ls->websocket_h2_method_seen ? ls->websocket_h2_method : NULL),
                 httpserverLogTextBytes(ls->websocket_h2_protocol_seen ? ls->websocket_h2_protocol : NULL),
                 ls->h2_path_length,
                 httpserverLogTextBytes(ls->websocket_h2_authority_seen ? ls->websocket_h2_authority : NULL),
                 httpserverLogTextBytes(ls->websocket_h2_version_seen ? ls->websocket_h2_version : NULL),
                 httpserverLogTextBytes(ls->websocket_h2_origin_seen ? ls->websocket_h2_origin : NULL),
                 httpserverLogTextBytes(ls->websocket_h2_subprotocol_seen ? ls->websocket_h2_subprotocol : NULL));
            return false;
        }

        if (ls->websocket_active)
        {
            if (! ls->h2_response_headers_sent)
            {
                if (! httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, false))
                {
                    return false;
                }
            }

            if (! httpserverTransportDrainWebSocketUp(t, l, ls))
            {
                return false;
            }
        }
    }
    else if (! drainUpEvents(t, l, ls))
    {
        return false;
    }

    return true;
}

bool httpserverTransportFeedHttp2Input(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    uint32_t       len  = sbufGetLength(buf);
    const uint8_t *ptr  = sbufGetRawPtr(buf);

    while (len > 0)
    {
        size_t        feed_len = min((size_t) len, (size_t) kHttpServerNghttp2RecvChunkBytes);
        nghttp2_ssize ret      = nghttp2_session_mem_recv2(ls->session, ptr, feed_len);
        if (ret < 0)
        {
            LOGE("HttpServer: nghttp2_session_mem_recv2 failed (%zd)", ret);
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        if (ret == 0)
        {
            LOGE("HttpServer: nghttp2_session_mem_recv2 consumed 0 bytes");
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        if ((size_t) ret > feed_len)
        {
            LOGE("HttpServer: nghttp2_session_mem_recv2 consumed beyond feed size (%zd > %zu)", ret, feed_len);
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        ptr += (size_t) ret;
        len -= (uint32_t) ret;
        /* Drain only after nghttp2 returns. Success preserves the carrier and
         * its session across the drain's neighbor callbacks. */
        if (! httpserverTransportDrainHttp2Received(t, l, ls))
        {
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }
    }

    bufferpoolReuseBuffer(pool, buf);
    return true;
}
