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
        sbuf_t  *buf   = httpFrameBuffer(pool, chunk);

        sbufSetLength(buf, chunk);
        sbufWriteLarge(buf, ptr, chunk);

        if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, buf))
        {
            return false;
        }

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

    if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, buf))
    {
        return false;
    }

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
    if (! lineIsAlive(target))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    discard lineCallWithRefWithBuf(target, tunnelNextUpStreamPayload, t, buf);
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

bool httpserverTransportDrainResponseBody(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    assert(ls->pending_down_draining);
    /* Each encoder owns its input before calling out. A chunk encoder can
     * publish an unsent suffix here before handing off a complete chunk. */
    while (! ls->websocket_close_sent)
    {
        sbuf_t *payload         = ls->pending_down_active;
        ls->pending_down_active = NULL;
        if (payload == NULL)
            payload = bufferqueuePopFront(&ls->pending_down);
        if (payload == NULL)
            break;
        if (! sendResponseBody(t, l, ls, payload))
            return false;
    }
    return true;
}

bool httpserverTransportWriteResponse(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload)
{
    const httpserver_tstate_t *ts = tunnelGetState(t);
    /* A Close reply can reenter before the receive loop retires the wire. */
    if (ls->websocket_close_sent || ls->websocket_close_received)
    {
        if (payload != NULL)
            lineReuseBuffer(l, payload);
        return true;
    }
    if (ls->pending_down_draining || (ts->websocket_enabled && ! ls->websocket_active) ||
        ls->runtime_proto == kHttpServerRuntimeUnknown ||
        (ls->runtime_proto == kHttpServerRuntimeHttp1 &&
         (! ls->h1_headers_parsed || (ts->websocket_enabled && ! ls->h1_response_headers_sent))) ||
        (ls->runtime_proto == kHttpServerRuntimeHttp2 && ls->h2_stream_id <= 0))
    {
        return payload == NULL || httpserverTransportQueuePendingDown(l, ls, payload);
    }

    /* A ready delivery can be larger than the backlog allowance. Publish
     * it separately and retain older queued data through header output. */
    if (bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        if (payload != NULL && ! httpserverTransportQueuePendingDown(l, ls, payload))
            return false;
        payload = NULL;
    }
    else if (payload == NULL && ls->split_role != kHttpServerSplitRoleDownload)
        return true;

    ls->pending_down_active   = payload;
    ls->pending_down_draining = true;
    if (! sendResponseHeaders(t, l, ls) || ! httpserverTransportDrainResponseBody(t, l, ls))
        return false;

    ls->pending_down_draining = false;
    return true;
}

bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    return httpserverTransportWriteResponse(t, l, ls, NULL);
}

static void httpserverTransportCloseDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, bool close_next,
                                               bool close_prev)
{
    /*
     * A failed transport operation can mean a re-entrant Finish already
     * destroyed the state while leaving the owner line alive. In that case the
     * callback that received Finish owns propagation; reflecting another
     * Finish from this unwinding failure path would violate the closed side.
     */
    if (UNLIKELY(! httpserverLinestateIsActive(ls)))
    {
        return;
    }

    if (ls->line_role == kHttpServerLineWire)
    {
        httpserverWireClose(t, l, close_prev);
        return;
    }

    lineRef(l);

    bool    send_next   = close_next && ! ls->next_finished;
    bool    send_prev   = close_prev && ! ls->prev_finished;
    line_t *next_target = send_next ? httpserverUpstreamTargetLine(ls, l) : NULL;

    ls->next_finished = true;
    ls->prev_finished = true;

    httpserverLinestateDestroy(ls);

    if (next_target != NULL && lineIsAlive(next_target))
    {
        tunnelNextUpStreamFinish(t, next_target);
    }

    if (lineIsAlive(l) && send_prev)
    {
        tunnelPrevDownStreamFinish(t, l);
    }

    lineUnref(l);
}

void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    httpserverTransportCloseDirections(t, l, ls, true, true);
}

void httpserverTransportCloseNextDirection(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    httpserverTransportCloseDirections(t, l, ls, true, false);
}

void httpserverTransportClosePrevDirection(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    httpserverTransportCloseDirections(t, l, ls, false, true);
}
