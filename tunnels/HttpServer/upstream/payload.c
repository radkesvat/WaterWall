#include "structure.h"

#include "loggers/network_logger.h"

static void failAndCloseU(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (lineIsAlive(l))
    {
        httpserverTransportCloseBothDirections(t, l, ls);
    }
}

/* The caller holds the wire through the receive and any response callbacks.
 * A protocol transition can leave an empty tail after consuming the header. */
static void processHttp2(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf)
{
    if ((buf != NULL && ! httpserverTransportFeedHttp2Input(t, l, ls, buf)) ||
        ! httpserverTransportFlushPendingDown(t, l, ls))
    {
        failAndCloseU(t, l, ls);
        return;
    }

    if (! ls->next_finished && ls->websocket_active && ls->h2_request_finished)
        httpserverTransportCloseBothDirections(t, l, ls);
}

/* Each receive drain holds one line reference across all of its slices,
 * including split pairing and replay after a deferred service close. */
static void processPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserver_tstate_t *ts = tunnelGetState(t);

    if (ls->split_role == kHttpServerSplitRoleUnknown || ls->split_role == kHttpServerSplitRoleUpload ||
        ls->split_role == kHttpServerSplitRoleDownload)
    {
        httpserverSplitProcessUpStreamPayload(t, l, buf);
        return;
    }

    if (ts->verbose)
    {
        LOGD("HttpServer: upstream payload runtime=%d len=%zu", ls->runtime_proto, sbufGetLength(buf));
    }

    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        httpserverTransportQueueUpgradePayload(t, l, buf, true);
        if (lineIsAlive(l) && ls->line != NULL && ! httpserverTransportFinishCustomUpgrade(t, l, ls))
            failAndCloseU(t, l, ls);
        return;
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        processHttp2(t, l, ls, buf);
        return;
    }

    if (ts->websocket_enabled && ls->websocket_active)
    {
        bufferstreamPush(&ls->in_stream, buf);
        if (! httpserverTransportDrainWebSocketUp(t, l, ls))
        {
            failAndCloseU(t, l, ls);
            return;
        }

        if (ls->websocket_close_received)
        {
            httpserverTransportCloseBothDirections(t, l, ls);
            return;
        }

        if (! httpserverTransportFlushPendingDown(t, l, ls))
            failAndCloseU(t, l, ls);
        return;
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ls->h1_request_finished)
    {
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpServer: ignoring bytes after the HTTP/1.1 request body");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        return;
    }

    bufferstreamPush(&ls->in_stream, buf);

    if (! httpserverTransportDetectRuntimeProtocol(t, l, ls))
    {
        failAndCloseU(t, l, ls);
        return;
    }

    /* The HTTP/2 preface contains CRLF CRLF at byte 18. Do not let the
     * HTTP/1 parser consume it while we are waiting for all 24 bytes. */
    if (ls->runtime_proto == kHttpServerRuntimeUnknown)
    {
        return;
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp1)
    {
        if (! httpserverTransportHandleHttp1RequestHeaderPhase(t, l, ls))
        {
            failAndCloseU(t, l, ls);
            return;
        }

        if (! tunnelIsActiveForLine(t, l))
        {
            return;
        }
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        sbuf_t *input = bufferstreamIsEmpty(&ls->in_stream) ? NULL : bufferstreamFullRead(&ls->in_stream);
        processHttp2(t, l, ls, input);
        return;
    }

    if ((ls->runtime_proto == kHttpServerRuntimeHttp1 && ls->h1_headers_parsed &&
         ! httpserverTransportDrainHttp1RequestBody(t, l, ls)) ||
        ! httpserverTransportFlushPendingDown(t, l, ls))
    {
        failAndCloseU(t, l, ls);
        return;
    }

    if (ls->websocket_active && ls->websocket_close_received)
        httpserverTransportCloseBothDirections(t, l, ls);
}

static void rejectInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->split_role != kHttpServerSplitRoleNone)
        httpserverSplitRejectInput(t, l);
    else
        httpserverTransportCloseBothDirections(t, l, ls);
}

static bool drainReceivedInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    sbuf_t *slice;
    while (ls->split_close == kHttpServerSplitCloseNone &&
           (slice = httpReceiveNext(&ls->receive, lineGetBufferPool(l))) != NULL)
    {
        processPayload(t, l, slice);
        if (! lineIsAlive(l) || ls->line == NULL)
        {
            return false;
        }
        /* A delayed request can select HTTP/1, raw Upgrade or HTTP/2. Once
         * ready, finish the detached wire and let its existing deadline cover
         * any outstanding DATA credit. A queued sibling owns its own turn. */
        if (ls->line_role == kHttpServerLineWire && ls->next_finished && ls->split_close == kHttpServerSplitCloseNone &&
            httpserverRequestReady(ls))
        {
            httpserverFinishResponse(t, l);
            if (! lineIsAlive(l) || ls->line == NULL)
                return false;
        }
        size_t limit = kHttpReceiveStreamBytes;
        if (ls->split_role == kHttpServerSplitRoleUpload && ls->h1_headers_parsed && ls->split_main_line == NULL)
        {
            httpserver_tstate_t *ts = tunnelGetState(t);
            limit = ts->no_split_upload_buffering_limit ? UINT32_MAX : (size_t) httpserverSplitWaitingLimit(l);
        }
        if (! httpReceiveSettle(&ls->in_stream, limit))
        {
            LOGW("HttpServer: closing connection: retained receive %s limit exceeded "
                 "(retained_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, charge_limit_bytes=%u)",
                 bufferstreamGetLength(&ls->in_stream) > limit ? "byte" : "storage charge",
                 bufferstreamGetLength(&ls->in_stream),
                 limit,
                 bufferstreamGetCharge(&ls->in_stream),
                 (unsigned) kHttpReceiveStreamCharge);
            rejectInput(t, l, ls);
            return false;
        }
    }
    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw && ! httpserverTransportFinishCustomUpgrade(t, l, ls) &&
        lineIsAlive(l) && ls->line != NULL)
        rejectInput(t, l, ls);
    return lineIsAlive(l) && ls->line != NULL;
}

bool httpserverDrainSplitInput(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->receive.draining);
    lineRef(l);
    bool ok = httpserverTransportDrainHttp1RequestBody(t, l, ls);
    if (ok && lineIsAlive(l) && ls->line != NULL)
    {
        /* Paired waiting input may have no queued slice to trigger settlement.
         * Bytes beyond this single request are already ignored by Payload. */
        if (ls->h1_request_finished)
            bufferstreamEmpty(&ls->in_stream);
        if (! httpReceiveSettle(&ls->in_stream, kHttpReceiveStreamBytes))
        {
            rejectInput(t, l, ls);
            ok = false;
        }
        else
            ok = drainReceivedInput(t, l, ls);
    }
    else
        ok = false;
    lineUnref(l);
    return ok;
}

void httpserverResumeInput(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->receive.draining)
        discard drainReceivedInput(t, l, ls);
}

void httpserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_close != kHttpServerSplitCloseNone &&
        ! (ls->line_role == kHttpServerLineWire && ls->split_close == kHttpServerSplitCloseResponse))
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
        LOGW("HttpServer: closing connection: nested receive refused: %s "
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

    discard drainReceivedInput(t, l, ls);
    lineUnref(l);
}
