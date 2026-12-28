#include "../common/transport.h"

#include "loggers/network_logger.h"

static bool processPayload(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, stream_input_t *wire)
{
    if (ls->runtime_proto == kHttpServerRuntimeUnknown && ! httpserverTransportDetectRuntimeProtocol(t, l, ls))
        return false;
    /* The HTTP/2 preface contains CRLF CRLF at byte 18. Wait for all 24. */
    if (ls->runtime_proto == kHttpServerRuntimeUnknown)
        return true;
    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        const bool ok = ls->receive.websocket_blocked ? httpserverTransportDrainWebSocketUp(t, l, ls)
                                                      : httpserverTransportFeedHttp2Input(t, l, ls, wire);
        /* WebSocket Close can follow a yielded DATA body in the frame
         * that set END_STREAM. Check for Close after draining the batch. */
        return ok && (ls->next_finished || ! ls->websocket_active || ! ls->h2_request_finished ||
                      ls->receive.websocket_blocked);
    }
    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        sbuf_t *buf = streamTakeBytes(wire, min(streamAvailable(wire), (size_t) kHttpReceiveSliceBytes));
        return buf && httpserverForwardUpstreamPayload(t, l, ls, buf);
    }
    if (ls->websocket_active)
        return httpserverTransportDrainWebSocketUp(t, l, ls);
    if (! ls->h1_headers_parsed)
        return httpserverTransportHandleHttp1RequestHeaderPhase(t, l, ls);
    if (ls->h1_request_finished || ls->next_finished)
    {
        if (httpserverVerboseEnabled(t) && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpServer: ignoring bytes after the HTTP/1.1 request body");
            ls->h1_trailing_bytes_logged = true;
        }
        streamConsume(wire, streamAvailable(wire));
        return true;
    }
    return httpserverTransportDrainHttp1RequestBody(t, l, ls);
}

static bool drainReceivedInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);

void httpserverResumeReceive(httpserver_lstate_t *ls)
{
    if (ls->split_close != kHttpServerSplitCloseNone)
        return;
    if (ls->split_role == kHttpServerSplitRoleUpload && ls->split_main_line && ! httpserverSplitStartService(ls))
    {
        httpserverSplitRejectInput(ls->tunnel, ls->line);
        return;
    }
    discard drainReceivedInput(ls->tunnel, ls->line, ls);
}

void httpserverUpdateRead(httpserver_lstate_t *ls)
{
    const bool control =
        ls->next_finished || (ls->runtime_proto == kHttpServerRuntimeHttp2 && h2DataPendingBytes(&ls->h2_data) != 0);
    httpReceiveControl(&ls->receive, ls->tunnel, ls->line, true, control);
}

void httpserverLinkReader(httpserver_lstate_t *wire, line_t *target)
{
    httpReceiveLink(&wire->receive, wire->tunnel, wire->line, target, true);
}

static bool drainReceivedInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    http_receive_t *receive = &ls->receive;
    stream_input_t *wire    = inputStream(tunnelInput(t, l, true));
    for (unsigned slices = 0; ls->split_close == kHttpServerSplitCloseNone; ++slices)
    {
        line_t                     *target = httpserverUpstreamTargetLine(ls, l);
        const http_receive_result_t ready  = httpReceiveCheck(receive, t, l, target, true, slices);
        if (ready == kHttpReceiveWaiting)
            return true;
        if (ready == kHttpReceiveRejected)
        {
            tunnelFailLine(t, l);
            return false;
        }
        if (! httpReceiveHasInput(receive))
        {
            httpReceiveDone(&ls->receive, t, l, true);
            break;
        }
        const size_t before  = streamAvailable(wire);
        const bool   resumed = receive->websocket_blocked;
        if (ls->split_role == kHttpServerSplitRoleUnknown || ls->split_role == kHttpServerSplitRoleUpload ||
            ls->split_role == kHttpServerSplitRoleDownload)
        {
            if (! httpserverSplitProcessUpstreamPayload(t, l, wire))
                return false;
            if (ls->split_role == kHttpServerSplitRoleUpload && ls->h1_request_finished)
            {
                /* The service edge can seal with a response still parked.
                 * This one-request upload no longer has a body consumer. */
                if (streamAvailable(wire))
                    streamConsume(wire, streamAvailable(wire));
                httpReceiveRetireSplit(receive, t, l, true);
                break;
            }
        }
        else if (! processPayload(t, l, ls, wire))
        {
            httpserverTransportCloseBothDirections(t, l, ls);
            return false;
        }
        else if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ls->websocket_close_received)
        {
            /* A valid Close can follow a yielded body after wire EOF.
             * Finish already sealed the wire and owns the service close. */
            if (ls->prev_finished)
                tunnelCompleteFinish(t, l);
            else
                tunnelCloseFrom(t, l);
            return true;
        }
        const size_t after = streamAvailable(wire);
        receive->draining  = receive->websocket_blocked || (after && (after < before || resumed));
    }
    if (ls->split_close == kHttpServerSplitCloseNone)
        httpserverProgressClose(ls);
    return true;
}

input_result_t httpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->prev_finished || ls->split_role == kHttpServerSplitRoleMoved ||
        (ls->split_role == kHttpServerSplitRoleUpload && ls->h1_request_finished) ||
        ls->split_close != kHttpServerSplitCloseNone)
    {
        inputDrop(input);
        return kInputReady;
    }
    stream_input_t *wire = inputStream(input);
    streamDiscardEmpty(wire);
    if (! streamAvailable(wire))
        return kInputReady;
    assert(! ls->receive.draining);
    ls->receive.draining = true;
    discard drainReceivedInput(t, l, ls);
    return kInputReady;
}
