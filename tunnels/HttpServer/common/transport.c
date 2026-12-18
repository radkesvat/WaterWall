#include "transport.h"

#include "loggers/network_logger.h"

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

        tunnelPrevDownStreamPayload(t, l, buf);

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

    tunnelPrevDownStreamPayload(t, l, buf);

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
    tunnelNextUpStreamPayload(t, target, buf);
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
    if (payload != NULL && ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        const size_t held = bufferqueueGetCharge(&ls->pending_down);
        if (held > kHttpServerUpgradeQueueChargeLimit ||
            sbufGetQueueCharge(payload) > kHttpServerUpgradeQueueChargeLimit - held)
        {
            lineReuseBuffer(l, payload);
            return false;
        }
        if (ls->receive.draining)
            return httpserverTransportQueuePendingDown(l, ls, payload);
    }
    if (ls->pending_down_draining || (ts->websocket_enabled && ! ls->websocket_active) ||
        ls->runtime_proto == kHttpServerRuntimeUnknown ||
        (ls->runtime_proto == kHttpServerRuntimeHttp1 &&
         (! ls->h1_headers_parsed || (ts->websocket_enabled && ! ls->h1_response_headers_sent))) ||
        (ls->runtime_proto == kHttpServerRuntimeHttp2 && ls->h2_stream_id <= 0))
    {
        return payload == NULL || httpserverTransportQueuePendingDown(l, ls, payload);
    }

    /* Keep a ready response outside the backlog allowance. */
    if (bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        if (payload != NULL && ! httpserverTransportQueuePendingDown(l, ls, payload))
            return false;
        payload = NULL;
    }
    else if (payload == NULL && ls->split_role != kHttpServerSplitRoleDownload)
        return true;

    buffer_pool_t *pool       = lineGetBufferPool(l);
    ls->pending_down_draining = true;
    if (! sendResponseHeaders(t, l, ls))
    {
        if (payload != NULL)
            bufferpoolReuseBuffer(pool, payload);
        return false;
    }

    /* Independent drains can receive a new response before a write
     * returns. Finish the current body before taking another entry. */
    while (! ls->websocket_close_sent)
    {
        if (payload == NULL)
        {
            payload = bufferqueuePopFront(&ls->pending_down);
            if (payload == NULL)
                break;
        }
        if (! sendResponseBody(t, l, ls, payload))
            return false;
        payload = NULL;
    }
    if (payload != NULL)
        bufferpoolReuseBuffer(pool, payload);
    ls->pending_down_draining = false;
    return true;
}

bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    return httpserverTransportWriteResponse(t, l, ls, NULL);
}

void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->line_role == kHttpServerLineWire)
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
    tunnelPrevDownStreamFinish(t, l);
}
