#include "transport.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

bool httpserverSendBytesDown(tunnel_t *t, line_t *l, const void *data, uint32_t len)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(! httpserverCanSendDownstream(ls)))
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
    if (UNLIKELY(! httpserverCanSendDownstream(ls)))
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
    if (ls->next_finished)
        return NULL;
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

static void resumeResponse(void *userdata)
{
    httpserver_lstate_t *ls = userdata;
    // The service can be closing after in-band EOF with earlier responses still parked.
    if (ls->split_main_line && ! tunnelDispatchHasTime(ls->split_main_line))
        return;
    if (! httpserverTransportFlushPendingDown(ls->tunnel, ls->line, ls))
        tunnelFailLine(ls->tunnel, ls->line);
}

static void resumeService(void *userdata)
{
    httpserver_lstate_t *main = userdata;
    if (main->split_download_line && main->source_paused)
    {
        main->source_paused = false;
        tunnelNextUpstreamResume(main->tunnel, main->line);
    }
}

bool httpserverAwaitResponseWire(httpserver_lstate_t *ls)
{
    assert(ls->split_role == kHttpServerSplitRoleDownload);
    if (ls->split_main_line)
    {
        tunnel_t            *t      = ls->tunnel;
        line_t              *source = ls->split_main_line;
        httpserver_lstate_t *main   = lineGetState(source, t);
        tunnelCancelFeedback(&main->source_resume);
        tunnelBlockDownstreamPayload(t, source);
        if (! main->source_paused && tunnelCanSend(t, source, true))
        {
            main->source_paused = true;
            tunnelNextUpstreamPause(t, source);
        }
    }
    return ls->prev_paused || tunnelFeedbackPending(&ls->source_resume) ||
           tunnelDecide(
               ls->tunnel, ls->line, false, kTunnelDecisionWritable, true, &ls->source_resume, resumeResponse, ls);
}

/* Split DATA belongs to this download across service retirement. Keep the
 * encoder cursor through the final delivery, including an empty silent gate. */
static bool drainResponse(tunnel_t *t, line_t *wire, httpserver_lstate_t *ls)
{
    const bool closing = ls->split_close == kHttpServerSplitCloseResponse;
    size_t     written = 0;
    for (unsigned count = 0;; ++count)
    {
        if (! tunnelCanSend(t, wire, false))
            return false;
        if (ls->prev_paused || tunnelNeighborPayloadBlocked(t, wire, false) || tunnelPressurePending(t, wire, false) ||
            httpOutputAtLimit(written, count))
        {
            if (ls->response_body && sbufGetQueueCharge(ls->response_body) > kHttpServerPendingCharge)
                return false;
            /* A cross-line header or short reply normally settles when
             * this frame returns. Recheck it once before gating service. */
            if (count && ! closing && ! ls->prev_paused && ! httpOutputAtLimit(written, count) &&
                tunnelDispatchHasRunnableEntries(wire))
                return tunnelDecide(t, wire, false, kTunnelDecisionReady, true, &ls->source_resume, resumeResponse, ls);
            return httpserverAwaitResponseWire(ls);
        }
        if (! ls->h1_response_headers_sent)
        {
            if (! sendResponseHeaders(t, wire, ls))
                return false;
            continue;
        }
        if (ls->response_body == NULL)
            ls->response_body = bufferqueuePopFront(&ls->pending_down);
        if (ls->response_body == NULL)
            break;
        if (! sbufGetLength(ls->response_body))
        {
            lineReuseBuffer(wire, ls->response_body);
            ls->response_body = NULL;
            continue;
        }
        sbuf_t *chunk = http1TakeChunk(lineGetBufferPool(wire), &ls->response_body, true, false);
        written += sbufGetLength(chunk);
        if (! httpserverSendRawDown(t, wire, ls, chunk))
            return false;
    }
    if (closing)
    {
        ls->fin_sent = true;
        if (! httpserverTransportSendHttp1FinalChunk(t, wire))
            return false;
        tunnelCompleteFinish(t, wire);
    }
    else if (ls->split_main_line)
    {
        httpserver_lstate_t *main = lineGetState(ls->split_main_line, t);
        tunnelUnblockDownstreamPayload(t, main->line);
        if (main->source_paused && tunnelCanSend(t, main->line, true) && ! tunnelFeedbackPending(&main->source_resume))
            return tunnelDecide(
                t, main->line, false, kTunnelDecisionInputDrained, false, &main->source_resume, resumeService, main);
    }
    return true;
}

bool httpserverTransportWriteResponse(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *payload)
{
    if (ls->split_role == kHttpServerSplitRoleNone)
    {
        assert(ls->service_started && payload != NULL);
        if (ls->websocket_close_sent || ls->websocket_close_received)
        {
            lineReuseBuffer(l, payload);
            return true;
        }
        if ((ls->runtime_proto == kHttpServerRuntimeUpgradedRaw &&
             sbufGetQueueCharge(payload) > kHttpServerUpgradeQueueChargeLimit) ||
            ! sendResponseHeaders(t, l, ls))
        {
            lineReuseBuffer(l, payload);
            return false;
        }
        return sendResponseBody(t, l, ls, payload);
    }
    assert(ls->split_role == kHttpServerSplitRoleDownload);
    if (ls->response_body != NULL || bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        if (payload != NULL && ! httpserverTransportQueuePendingDown(l, ls, payload))
            return false;
        payload = NULL;
    }

    if (payload != NULL)
        ls->response_body = payload;
    return tunnelFeedbackPending(&ls->source_resume) || drainResponse(t, l, ls);
}

bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    return httpserverTransportWriteResponse(t, l, ls, NULL);
}

void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->split_role != kHttpServerSplitRoleNone)
        httpserverSplitRejectInput(t, l);
    else if (tunnelFinishIsDeferred(t, l) || (ls->service_started && ! ls->websocket_close_received))
        tunnelFailLine(t, l);
    else
        tunnelCloseFrom(t, l);
}
