#include "transport.h"

#include "loggers/network_logger.h"
#include "tunnel_stream.h"

/* A delayed request can select HTTP/1 or Upgrade before the due timer
 * runs. Check at each new handoff, never partway through a frame. */
static bool canStartOutput(httpserver_lstate_t *ls)
{
    return httpserverCanSendDownstream(ls) && (ls->close_drain_deadline_ms == 0 || httpserverCloseDrainAllowed(ls));
}

bool httpserverSendBytesDown(tunnel_t *t, line_t *l, const void *data, uint32_t len)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(! canStartOutput(ls)))
    {
        return false;
    }

    if (len == 0)
    {
        return true;
    }

    buffer_pool_t *pool      = lineGetBufferPool(l);
    uint32_t       max_chunk = bufferpoolGetLargeBufferSize(pool);
    if (max_chunk == 0)
    {
        return false;
    }

    const uint8_t *ptr = (const uint8_t *) data;
    uint32_t       rem = len;

    while (rem > 0)
    {
        uint32_t chunk = min(rem, max_chunk);
        sbuf_t  *buf =
            ls->runtime_proto == kHttpServerRuntimeHttp2 ? httpDataBuffer(pool, chunk) : httpFrameBuffer(pool, chunk);

        sbufSetLength(buf, chunk);
        sbufWriteLarge(buf, ptr, chunk);

        tunnelPrevDownstreamPayload(t, l, buf);

        if (UNLIKELY(! httpserverCanSendDownstream(ls)))
        {
            return false;
        }

        ptr += chunk;
        rem -= chunk;
    }

    return true;
}

bool httpserverSendRawDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf)
{
    if (UNLIKELY(! canStartOutput(ls)))
    {
        if (buf != NULL)
        {
            lineReuseBuffer(l, buf);
        }
        return false;
    }

    if (buf == NULL)
    {
        return true;
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        return httpserverTransportSendHttp2DataFrame(t, l, ls, buf, false);
    }

    tunnelPrevDownstreamPayload(t, l, buf);

    return httpserverCanSendDownstream(ls);
}

line_t *httpserverUpstreamTargetLine(httpserver_lstate_t *ls, line_t *fallback)
{
    if (ls->line_role == kHttpServerLineWire)
        return ls->service_line;
    if (ls->split_role == kHttpServerSplitRoleUpload && ls->split_main_line != NULL)
    {
        return ls->split_main_line;
    }
    return fallback;
}

bool httpserverForwardUpstreamPayload(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf)
{
    if (ls->next_finished)
    {
        lineReuseBuffer(l, buf);
        return true;
    }
    line_t *target = httpserverUpstreamTargetLine(ls, l);
    if (target != l && ! lineCanStartWork(target, t))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    tunnelNextUpstreamPayload(t, target, buf);
    return lineIsAlive(l) && httpserverLinestateIsActive(ls) &&
           (ls->next_finished || httpserverUpstreamTargetLine(ls, l) == target);
}

bool httpserverTransportQueuePendingDown(line_t *l, httpserver_lstate_t *ls, sbuf_t *payload)
{
    if (bufferqueueTryPushBack(&ls->pending_down, &payload))
        return true;
    const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->pending_down_budget);
    const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->pending_down_budget);
    const size_t               incoming_bytes  = sbufGetLength(payload);
    const size_t               incoming_charge = sbufGetQueueCharge(payload);
    LOGW("HttpServer: refusing pending payload: %s "
         "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
         incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
         : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                          : "queue admission failed",
         usage.bytes,
         incoming_bytes,
         limits.bytes,
         usage.charge,
         incoming_charge,
         limits.charge);
    lineReuseBuffer(l, payload);
    return false;
}

static bool sendResponseHeaders(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->runtime_proto == kHttpServerRuntimeHttp2 && ! ls->h2_response_headers_sent)
        return httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, false);

    if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ! ls->h1_response_headers_sent)
    {
        ls->h1_response_headers_sent = true;
        return httpserverTransportSendHttp1ResponseHeaders(t, l);
    }
    return true;
}

static bool sendResponseBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf)
{
    if (ls->websocket_active)
        return httpserverTransportSendWebSocketData(t, l, ls, buf);
    if (ls->runtime_proto == kHttpServerRuntimeHttp1)
        return httpserverTransportSendHttp1Chunk(t, l, buf);
    return httpserverSendRawDown(t, l, ls, buf);
}

static line_t *responseSource(httpserver_lstate_t *ls)
{
    return ls->split_role == kHttpServerSplitRoleDownload ? ls->split_main_line : ls->service_line;
}

static void resumeResponse(void *userdata)
{
    httpserver_lstate_t *ls   = userdata;
    tunnel_t            *t    = ls->tunnel;
    line_t              *wire = ls->line;
    if (! lineCanStartWork(wire, t) || ls->next_finished)
        return;
    if (! httpserverTransportFlushPendingDown(t, wire, ls) && lineCanStartWork(wire, t))
        httpserverTransportCloseBothDirections(t, wire, ls);
}

bool httpserverAwaitResponseWire(httpserver_lstate_t *ls)
{
    line_t *source = responseSource(ls);
    assert(source != NULL);
    if (! ls->source_paused)
    {
        ls->source_paused = true;
        if (! ls->prev_paused)
            tunnelNextUpstreamPause(ls->tunnel, source);
    }
    if (ls->prev_paused || tunnelFeedbackPending(&ls->source_resume))
        return true;
    if (tunnelNeighborPayloadBlocked(ls->tunnel, ls->line, false))
        return tunnelAfterNeighborGateClears(ls->tunnel, ls->line, false, &ls->source_resume, resumeResponse, ls);
    return tunnelAfterLinkedPayload(source, ls->line, false, &ls->source_resume, resumeResponse, ls);
}

/* The separate wire owns an accepted response even when its service
 * finishes. Keep only the current encoder cursor outside the startup FIFO. */
static bool drainResponse(tunnel_t *t, line_t *wire, httpserver_lstate_t *ls)
{
    size_t written = 0;
    for (unsigned count = 0;; ++count)
    {
        if (ls->response_body == NULL)
            ls->response_body = bufferqueuePopFront(&ls->pending_down);
        const bool more = ls->response_body != NULL;
        if (! more && (! ls->source_paused || ls->next_finished))
            return true;
        /* A WebSocket frame is indivisible. A large one needs an idle
         * wire for immediate delivery, outside the service traversal. */
        const bool wait_frame =
            more && ls->websocket_active &&
            (tunnelNeighborPayloadBlocked(t, wire, false) ||
             (sbufGetLength(ls->response_body) > kTunnelPayloadHandoffBytes && ! tunnelDispatchCanStartBatch(wire)));
        if (! ls->next_finished && (wait_frame || ls->prev_paused || tunnelDeliveryPending(wire, false) ||
                                    written >= kTunnelPayloadHandoffBytes || count == 64))
        {
            if (more && sbufGetQueueCharge(ls->response_body) > kHttpServerPendingCharge)
                return false;
            /* A queued header normally drains at the end of this call.
             * Settle it before deciding whether a short reply needs pressure. */
            if (! ls->source_paused && ! ls->prev_paused && tunnelDispatchHasRunnableEntries(wire) &&
                sbufGetLength(ls->response_body) <= kTunnelPayloadHandoffBytes)
                return tunnelAfterLinkedFeedback(wire, responseSource(ls), &ls->source_resume, resumeResponse, ls);
            return httpserverAwaitResponseWire(ls);
        }
        if (! more)
        {
            ls->source_paused = false;
            tunnelNextUpstreamResume(t, responseSource(ls));
            return true;
        }
        if (ls->next_finished && (ls->prev_paused || tunnelNeighborPayloadBlocked(t, wire, false)))
            return false;

        sbuf_t *body = ls->response_body;
        if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ! ls->websocket_active && sbufGetLength(body) != 0)
        {
            sbuf_t *chunk = http1TakeChunk(lineGetBufferPool(wire), &ls->response_body, true, false);
            written += sbufGetLength(chunk);
            if (! httpserverSendRawDown(t, wire, ls, chunk))
                return false;
        }
        else
        {
            if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw && ! ls->next_finished)
                body = tunnelTakeStreamPiece(wire, false, &ls->response_body);
            else
                ls->response_body = NULL;
            written += sbufGetLength(body);
            if (! sendResponseBody(t, wire, ls, body))
                return false;
        }
    }
}

bool httpserverTransportWriteResponse(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload)
{
    const httpserver_tstate_t *ts = tunnelGetState(t);
    /* A service response may arrive after Close on the separate wire. */
    if (ls->websocket_close_sent || ls->websocket_close_received)
    {
        if (payload != NULL)
            lineReuseBuffer(l, payload);
        return true;
    }
    if (ls->line_role == kHttpServerLineDirect && ls->split_role == kHttpServerSplitRoleNone)
    {
        assert(ls->h1_headers_parsed && payload != NULL);
        if (! sendResponseHeaders(t, l, ls))
        {
            lineReuseBuffer(l, payload);
            return false;
        }
        return sendResponseBody(t, l, ls, payload);
    }
    if (payload != NULL && ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        const size_t held =
            bufferqueueGetCharge(&ls->pending_down) + (ls->response_body ? sbufGetQueueCharge(ls->response_body) : 0);
        if (held > kHttpServerUpgradeQueueChargeLimit ||
            sbufGetQueueCharge(payload) > kHttpServerUpgradeQueueChargeLimit - held)
        {
            lineReuseBuffer(l, payload);
            return false;
        }
        if (ls->receive.draining)
            return httpserverTransportQueuePendingDown(l, ls, payload);
    }
    if ((ts->websocket_enabled && ! ls->websocket_active) || ls->runtime_proto == kHttpServerRuntimeUnknown ||
        (ls->runtime_proto == kHttpServerRuntimeHttp1 &&
         (! ls->h1_headers_parsed || (ts->websocket_enabled && ! ls->h1_response_headers_sent))) ||
        (ls->runtime_proto == kHttpServerRuntimeHttp2 && ls->h2_stream_id <= 0))
    {
        return payload == NULL || httpserverTransportQueuePendingDown(l, ls, payload);
    }

    if (ls->response_body != NULL || bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        if (payload != NULL && ! httpserverTransportQueuePendingDown(l, ls, payload))
            return false;
        payload = NULL;
    }
    else if (payload == NULL && ls->split_role != kHttpServerSplitRoleDownload &&
             (! ls->source_paused || ls->runtime_proto == kHttpServerRuntimeHttp2))
        return true;

    if (! sendResponseHeaders(t, l, ls))
    {
        if (payload != NULL)
            lineReuseBuffer(l, payload);
        return false;
    }
    if (ls->runtime_proto != kHttpServerRuntimeHttp2)
    {
        if (payload != NULL)
            ls->response_body = payload;
        return tunnelFeedbackPending(&ls->source_resume) || drainResponse(t, l, ls);
    }

    /* The nghttp2 provider owns pacing and credit after stream selection. */
    if (payload != NULL)
        return sendResponseBody(t, l, ls, payload);
    while ((payload = bufferqueuePopFront(&ls->pending_down)) != NULL)
        if (! sendResponseBody(t, l, ls, payload))
            return false;
    return true;
}

bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    /* A detached HTTP/1 greeting belongs to the wire's final output turn.
     * The opening request still runs in the opposite direction. */
    if (ls->line_role == kHttpServerLineWire && ls->next_finished && ! ls->finish_dispatching &&
        ls->runtime_proto != kHttpServerRuntimeHttp2)
        return true;
    if (ls->line_role == kHttpServerLineDirect && ls->split_role == kHttpServerSplitRoleNone)
    {
        if (ls->h1_headers_parsed && ! ls->prev_paused && ! ls->next_finished)
            tunnelUnblockDownstreamPayload(t, l);
        return true;
    }
    return httpserverTransportWriteResponse(t, l, ls, NULL);
}

void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->split_role != kHttpServerSplitRoleNone)
        httpserverSplitRejectInput(t, l);
    else if (ls->line_role == kHttpServerLineWire)
        httpserverWireClose(t, l, true);
    else if (ls->line == l)
    {
        ls->prev_finished = true;
        ls->next_finished = true;
        tunnelCloseFrom(t, l, httpserverCleanupLine);
    }
}

void httpserverTransportClosePrevDirection(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->line_role == kHttpServerLineWire)
    {
        httpserverWireClose(t, l, true);
        return;
    }
    /* Only the direct HTTP/1 service Finish uses this path on a shared line. */
    httpserverLinestateDestroy(ls);
    tunnelPrevDownstreamFinish(t, l);
}
