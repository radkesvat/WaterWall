#include "transport.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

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

/* A second service reply can enter while the download waits for
 * header feedback. The service can then retire before either reply is
 * encoded. Reserve both the later reply and its ordering on this wire. */
static bool queueDownloadReply(line_t *l, httpserver_lstate_t *ls, sbuf_t *payload)
{
    assert(ls->split_role == kHttpServerSplitRoleDownload);
    if (! ls->pending_down.budget)
    {
        bufferbudgetInit(&ls->pending_down_budget,
                         (buffer_budget_cost_t) {kHttpServerPendingBytes, kHttpServerPendingCharge});
        bufferqueueAttachBudget(&ls->pending_down, &ls->pending_down_budget);
    }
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

static void resumeResponse(httpserver_lstate_t *ls)
{
    /* A departing download no longer needs output. Its own Finish
     * detaches the service and retires the surviving upload. */
    if (tunnelOutputSealed(ls->tunnel, ls->line, false))
        return;
    // The service can be closing after in-band EOF with earlier responses still parked.
    if (ls->split_main_line && ! tunnelDispatchHasTime(ls->split_main_line))
        return;
    if (! httpserverTransportFlushPendingDown(ls->tunnel, ls->line, ls))
        tunnelFailLine(ls->tunnel, ls->line);
}

void httpserverWireReady(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpServerSplitRoleDownload)
    {
        resumeResponse(ls);
        return;
    }
    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        httpserverResumeHttp2(ls);
        return;
    }
    if (! tunnelOutputSealed(t, l, false) && tunnelWriteDrain(t, l, false) != kTunnelFlowProceed)
        return;
    tunnelReleaseDownstreamInput(t, l);
}

bool httpserverAwaitResponseWire(httpserver_lstate_t *ls)
{
    assert(ls->split_role == kHttpServerSplitRoleDownload);
    if (ls->split_main_line)
        tunnelHoldDownstreamInput(ls->tunnel, ls->split_main_line);
    if (tunnelNotifyPending(ls->tunnel, ls->line, false, kNotifyTurn))
        return true;
    const tunnel_progress_t progress = tunnelWriteDrain(ls->tunnel, ls->line, false);
    if (progress != kTunnelFlowProceed)
        return progress == kTunnelFlowWaiting;
    return tunnelRequestTurn(ls->tunnel, ls->line, false, true);
}

/* Service replies belong to the download half only. A blocked writer
 * already has its own release wake. Watch for the next hold while clear. */
bool httpserverWatchDownload(httpserver_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    if (! ls->split_main_line || ! tunnelOutputOpen(t, ls->line, false) ||
        ! tunnelDispatchAdmitCallback(ls->split_main_line, t))
        return true;
    if (tunnelConsumerPaused(t, ls->line, false))
        return httpserverAwaitResponseWire(ls);
    return tunnelNotifyPressure(t, ls->line, false, false);
}

void httpserverProgress(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls    = lineGetState(l, t);
    const bool           write = tunnelNotified(t, l, false, kNotifyTurn);
    if (! write && tunnelNotified(t, l, false, kNotifyPressure) && ! httpserverWatchDownload(ls))
    {
        tunnelFailLine(t, l);
        return;
    }
    if (tunnelNotified(t, l, true, kHttpReceiveProgress))
    {
        if (ls->split_role == kHttpServerSplitRoleMain)
        {
            httpserver_lstate_t *upload = lineGetState(ls->split_upload_line, t);
            httpReceiveTargetProgress(&upload->receive);
            return;
        }
        /* The reader can close this wire. Leave a simultaneous writer
         * turn to WW so retirement can revoke it. */
        if (write && ! tunnelRequestTurn(t, l, false, true))
            tunnelFailLine(t, l);
        else
            httpserverResumeReceive(ls);
        return;
    }
    if (write)
    {
        if (ls->split_close == kHttpServerSplitCloseFinish)
            tunnelCloseFrom(t, l);
        else
            httpserverWireReady(t, l);
    }
}

/* Split DATA belongs to this download across service retirement. Keep the
 * encoder cursor through the final delivery, including a held receiver. */
static bool drainResponse(tunnel_t *t, line_t *wire, httpserver_lstate_t *ls)
{
    const bool closing = ls->split_close == kHttpServerSplitCloseResponse;
    size_t     written = 0;
    for (unsigned count = 0;; ++count)
    {
        if (! tunnelCanSend(t, wire, false))
            return false;
        const bool paused = tunnelConsumerPaused(t, wire, false);
        if (paused || tunnelNeighborPayloadBlocked(t, wire, false) || httpOutputAtLimit(written, count))
        {
            if (ls->response_body && sbufGetQueueCharge(ls->response_body) > kHttpServerPendingCharge)
                return false;
            /* A cross-line header or short reply normally settles when
             * this frame returns. Recheck it once before gating service. */
            if (count && ! closing && ! paused && ! httpOutputAtLimit(written, count) &&
                tunnelDispatchHasRunnableEntries(wire))
                return tunnelRequestTurn(t, wire, false, true);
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
        if (! httpserverTransportSendHttp1FinalChunk(t, wire))
            return false;
        tunnelCompleteFinish(t, wire);
    }
    else if (ls->split_main_line)
    {
        if (! httpserverWatchDownload(ls))
            return false;
        tunnelReleaseDownstreamInput(t, ls->split_main_line);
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
        if (! sendResponseHeaders(t, l, ls))
        {
            lineReuseBuffer(l, payload);
            return false;
        }
        return sendResponseBody(t, l, ls, payload);
    }
    assert(ls->split_role == kHttpServerSplitRoleDownload);
    if (ls->response_body != NULL || bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        if (payload != NULL && ! queueDownloadReply(l, ls, payload))
            return false;
        payload = NULL;
    }

    if (payload != NULL)
        ls->response_body = payload;
    return tunnelNotifyPending(ls->tunnel, ls->line, false, kNotifyTurn) || tunnelRetryPending(t, l, false) ||
           drainResponse(t, l, ls);
}

bool httpserverTransportFlushPendingDown(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    return httpserverTransportWriteResponse(t, l, ls, NULL);
}

void httpserverTransportCloseBothDirections(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->split_role != kHttpServerSplitRoleNone)
        httpserverSplitRejectInput(t, l);
    else if (tunnelFinishIsDeferred(t, l) || ls->service_started)
        tunnelFailLine(t, l);
    else
        tunnelCloseFrom(t, l);
}
