#include "../common/transport.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

/* A resumed WebSocket body belongs to the preceding library batch.
 * Finish it before admitting new HTTP/2 DATA into the decoder. */
static bool processPayload(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, stream_input_t *wire)
{
    if (ls->receive.websocket_blocked)
        return httpclientTransportDrainWebSocketDown(t, l, ls);
    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        return httpclientTransportFeedHttp2Input(t, l, ls, wire);
    if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
    {
        sbuf_t *buf = streamTakeBytes(wire, min(streamAvailable(wire), (size_t) kHttpReceiveSliceBytes));
        return buf && httpclientForwardDownstreamPayload(t, l, ls, buf);
    }
    if (ls->websocket_active)
        return httpclientTransportDrainWebSocketDown(t, l, ls);
    if (! ls->h1_headers_parsed)
        return httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, ls);
    if (ls->response_complete || ls->prev_finished)
    {
        if (httpclientVerboseEnabled(t) && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpClient: ignoring bytes after the HTTP/1.1 response body");
            ls->h1_trailing_bytes_logged = true;
        }
        streamConsume(wire, streamAvailable(wire));
        return true;
    }
    return httpclientTransportDrainHttp1Body(t, l, ls);
}

static void rejectInput(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->h1_headers_parsed &&
        (ls->runtime_proto == kHttpClientRuntimeHttp1 || ls->runtime_proto == kHttpClientRuntimeUpgradedRaw))
        tunnelFailLine(t, l);
    else if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        httpclientSplitRejectInput(t, l);
    else
        httpclientTransportCloseBothDirections(t, l, ls);
}

static void drainReceive(httpclient_lstate_t *ls);

void httpclientResumeReceive(httpclient_lstate_t *ls)
{
    if (! ls->split_retiring)
        drainReceive(ls);
}

void httpclientUpdateRead(httpclient_lstate_t *ls)
{
    const httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    const bool                 negotiating =
        ls->runtime_proto == kHttpClientRuntimeWaitUpgrade || (ts->websocket_enabled && ! ls->websocket_active);
    const bool control = negotiating || ls->prev_finished ||
                         (ls->runtime_proto == kHttpClientRuntimeHttp2 && h2DataPendingBytes(&ls->h2_data) != 0);
    httpReceiveControl(&ls->receive, ls->tunnel, ls->line, false, control);
}

void httpclientLinkReader(httpclient_lstate_t *wire, line_t *target)
{
    httpReceiveLink(&wire->receive, wire->tunnel, wire->line, target, false);
}

input_result_t httpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->split_retiring || ls->next_finished || ls->split_role == kHttpClientSplitRoleUpload)
    {
        inputDrop(input);
        return kInputReady;
    }
    if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
    {
        inputForward(input);
        return kInputReady;
    }
    stream_input_t *wire = inputStream(input);
    streamDiscardEmpty(wire);
    if (! streamAvailable(wire))
        return kInputReady;
    /* A peer Close can follow the handshake in the same delivery. */
    assert(! ls->receive.draining && ! ls->pending_up_draining);
    ls->receive.draining          = true;
    const httpclient_tstate_t *ts = tunnelGetState(t);
    ls->pending_up_draining       = httpclientUsesHttp2(ts) && ts->websocket_enabled && ! ls->websocket_active;
    drainReceive(ls);
    return kInputReady;
}

static void drainReceive(httpclient_lstate_t *ls)
{
    tunnel_t       *t       = ls->tunnel;
    line_t         *l       = ls->line;
    http_receive_t *receive = &ls->receive;
    stream_input_t *wire    = inputStream(tunnelInput(t, l, false));
    for (unsigned slices = 0;; ++slices)
    {
        line_t                     *target = httpclientDownstreamTargetLine(ls, l);
        const http_receive_result_t ready  = httpReceiveCheck(receive, t, l, target, false, slices);
        if (ready == kHttpReceiveWaiting)
            return;
        if (ready == kHttpReceiveRejected)
        {
            tunnelFailLine(t, l);
            return;
        }
        if (! httpReceiveHasInput(receive))
            break;
        const size_t before  = streamAvailable(wire);
        const bool   resumed = receive->websocket_blocked;
        if (! processPayload(t, l, ls, wire))
        {
            rejectInput(t, l, ls);
            return;
        }
        /* A Close can follow the 101, a fresh body or a resumed body.
         * HTTP/2 has its own drain for the final DATA and END_STREAM. */
        if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->websocket_close_received)
        {
            if (ls->next_finished)
                tunnelCompleteFinish(t, l);
            else
                tunnelCloseFrom(t, l);
            return;
        }
        /* A partial header or control frame needs another delivery. */
        const size_t after = streamAvailable(wire);
        receive->draining  = receive->websocket_blocked || (after && (after < before || resumed));
    }
    httpReceiveDone(&ls->receive, t, l, false);
    if (ls->split_role == kHttpClientSplitRoleNone)
        httpclientUpdateRead(ls);
    if (ls->pending_up_draining)
    {
        ls->pending_up_draining = false;
        if (httpclientTransportFlushPendingUp(t, l, ls) == kHttpClientUploadFailed)
        {
            httpclientTransportCloseBothDirections(t, l, ls);
            return;
        }
    }
    /* A deferred wire EOF must reach close processing with uploads still gated. */
    else if (! ls->next_finished && tunnelInputHeld(t, l, true) &&
             ((ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->websocket_active) ||
              ls->runtime_proto == kHttpClientRuntimeUpgradedRaw))
    {
        tunnelStartupOpen(t, l, ! ls->websocket_active);
        return;
    }
    httpclientProgressClose(t, l, ls);
}
