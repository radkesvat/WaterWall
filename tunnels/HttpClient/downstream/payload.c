#include "structure.h"

#include "loggers/network_logger.h"

static void failAndCloseD(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (lineIsAlive(l))
    {
        httpclientTransportCloseBothDirections(t, l, ls);
    }
}

static void processPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    httpclient_tstate_t *ts = tunnelGetState(t);

    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
    {
        httpclientSplitProcessDownStreamPayload(t, l, buf);
        return;
    }

    lineRef(l);

    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->response_complete)
    {
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpClient: ignoring bytes after the HTTP/1.1 response body");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        lineUnref(l);
        return;
    }

    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
    {
        if (! httpclientTransportFeedHttp2Input(t, l, ls, buf))
        {
            failAndCloseD(t, l, ls);
            lineUnref(l);
            return;
        }
        /* The owned carrier drains a Close reply under its original deadline. */
        lineUnref(l);
        return;
    }

    if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
    {
        if (ls->prev_finished)
        {
            lineReuseBuffer(l, buf);
            lineUnref(l);
            return;
        }

        if (! httpclientTransportQueueRawInput(t, l, buf, false))
        {
            failAndCloseD(t, l, ls);
        }
        lineUnref(l);
        return;
    }

    if (ts->websocket_enabled && ls->websocket_active)
    {
        bufferstreamPush(&ls->in_stream, buf);
        if (! httpclientTransportDrainWebSocketDown(t, l, ls))
        {
            failAndCloseD(t, l, ls);
            lineUnref(l);
            return;
        }
        if (ls->websocket_close_received)
        {
            httpclientTransportCloseBothDirections(t, l, ls);
            lineUnref(l);
            return;
        }
        lineUnref(l);
        return;
    }

    bufferstreamPush(&ls->in_stream, buf);

    if (! httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, ls))
    {
        failAndCloseD(t, l, ls);
        lineUnref(l);
        return;
    }

    if (! tunnelIsActiveForLine(t, l))
    {
        lineUnref(l);
        return;
    }

    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
    {
        if (! bufferstreamIsEmpty(&ls->in_stream))
        {
            sbuf_t *leftover = bufferstreamFullRead(&ls->in_stream);
            if (! httpclientTransportFeedHttp2Input(t, l, ls, leftover))
            {
                failAndCloseD(t, l, ls);
                lineUnref(l);
                return;
            }
        }

        lineUnref(l);
        return;
    }

    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->h1_headers_parsed)
    {
        if (! httpclientTransportDrainHttp1Body(t, l, ls))
        {
            failAndCloseD(t, l, ls);
            lineUnref(l);
            return;
        }
    }

    /*
     * response_complete is an HTTP framing boundary, not a Waterwall half-close.
     * Keep the line open until the transport delivers downstream Finish.
     */

    if (ts->websocket_enabled && ls->websocket_active && ls->websocket_close_received)
    {
        httpclientTransportCloseBothDirections(t, l, ls);
        lineUnref(l);
        return;
    }

    lineUnref(l);
}

static void rejectInput(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        httpclientSplitRejectInput(t, l);
    else
        httpclientTransportCloseBothDirections(t, l, ls);
}

void httpclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->split_retiring)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    lineRef(l);
    const http_receive_result_t admitted = httpReceiveAdmit(&ls->receive, lineGetBufferPool(l), buf);
    if (admitted == kHttpReceiveRejected)
    {
        const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->receive.budget);
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->receive.budget);
        const size_t               incoming_bytes  = sbufGetLength(buf);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("HttpClient: closing connection: nested receive refused: %s "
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
        lineReuseBuffer(l, buf);
        rejectInput(t, l, ls);
    }
    if (admitted != kHttpReceiveDrain)
    {
        lineUnref(l);
        return;
    }

    /* A WebSocket handshake and peer Close may share one delivery across
     * several receive slices. Keep nested writes behind the startup queue
     * until all of that input has been decoded. */
    const httpclient_tstate_t *ts                = tunnelGetState(t);
    const bool                 opening_websocket = ts->websocket_enabled && ! ls->websocket_active;
    if (opening_websocket)
    {
        assert(! ls->pending_up_draining);
        ls->pending_up_draining = true;
    }

    sbuf_t *slice;
    while ((slice = httpReceiveNext(&ls->receive, lineGetBufferPool(l))) != NULL)
    {
        processPayload(t, l, slice);
        if (! lineIsAlive(l) || ls->line == NULL || ls->split_retiring)
        {
            lineUnref(l);
            return;
        }
        size_t limit = kHttpReceiveStreamBytes;
        if (! httpReceiveSettle(&ls->in_stream, limit))
        {
            LOGW("HttpClient: closing connection: retained receive %s limit exceeded "
                 "(retained_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, charge_limit_bytes=%u)",
                 bufferstreamGetLength(&ls->in_stream) > limit ? "byte" : "storage charge",
                 bufferstreamGetLength(&ls->in_stream),
                 limit,
                 bufferstreamGetCharge(&ls->in_stream),
                 (unsigned) kHttpReceiveStreamCharge);
            rejectInput(t, l, ls);
            lineUnref(l);
            return;
        }
    }
    if (opening_websocket)
    {
        ls->pending_up_draining = false;
        if (ls->websocket_active && ! httpclientTransportFlushPendingUp(t, l, ls))
        {
            failAndCloseD(t, l, ls);
            lineUnref(l);
            return;
        }
    }
    else if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw && ! httpclientTransportFinishCustomUpgrade(t, l, ls) &&
             lineIsAlive(l) && ls->line != NULL)
        rejectInput(t, l, ls);
    if (lineIsAlive(l) && ls->line != NULL)
        httpclientProgressClose(t, l, ls);
    lineUnref(l);
}
