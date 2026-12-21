#include "structure.h"

#include "loggers/network_logger.h"

static bool waitForWireInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    ls->finish_dispatching = false;
    /* Opening HEADERS and later WINDOW_UPDATE share one fixed deadline. */
    if (ls->close_drain_timer == NULL && ! httpserverArmCloseDrain(ls))
    {
        httpserverTransportClosePrevDirection(t, l, ls);
        return false;
    }
    if (! ls->receive.paused)
        return true;
    httpserverReadPressure(t, l, false);
    /* Worker Stop can enter this helper outside a loop callback. Its
     * independent wire hold protects the allocation across Resume. */
    return lineCanStartWork(l, t);
}

void httpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpServerLineService)
    {
        httpserverServiceFinish(t, l);
        return;
    }
    discard httpserverFinishResponse(t, l);
}

/* True only when the caller can continue draining request input. */
bool httpserverFinishResponse(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserver_tstate_t *ts = tunnelGetState(t);

    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownstreamFinish(t, l);
        return false;
    }

    if (ls->finish_dispatching)
    {
        /* Wire input can observe END_STREAM during its final write and
         * invoke this continuation before the active Finish returns. */
        return true;
    }

    /* A control frame may advance only part of a blocked final provider. */
    if (ls->fin_sent && ! ls->h2_end_stream_emitted && ls->close_drain_timer != NULL)
        return true;

    ls->next_finished      = true;
    ls->finish_dispatching = true;
    if (ls->line_role == kHttpServerLineDirect && ! ls->h1_headers_parsed)
        goto close;

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        httpserverStartCloseDrain(ls);
    }

    /* The backend can send a greeting and close before the client opens
     * the request. Keep accepted bytes on the independent wire only. */
    if (httpserverWireWaitingForRequest(ls))
    {
        return waitForWireInput(t, l, ls);
    }

    /* On a direct line the response writer has returned before Finish.
     * An independent wire can still own a pending response. */
    const bool drained = httpserverTransportFlushPendingDown(t, l, ls);
    if (! drained)
        goto close;

    if (ts->websocket_enabled && ls->websocket_active)
    {
        if (! httpserverTransportSendWebSocketClose(t, l, ls))
            goto close;
    }
    else if (ls->runtime_proto == kHttpServerRuntimeHttp1)
    {
        if (! ls->h1_response_headers_sent)
        {
            if (! httpserverTransportSendHttp1ResponseHeaders(t, l))
                goto close;
            ls->h1_response_headers_sent = true;
        }

        if (! httpserverTransportSendHttp1FinalChunk(t, l))
            goto close;
    }
    else if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        if (! ls->h2_response_headers_sent)
        {
            if (! httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, true))
                goto close;
            ls->fin_sent = true;
        }
        else if (! ls->fin_sent)
        {
            ls->fin_sent = true;
            if (! httpserverTransportSendHttp2DataFrame(t, l, ls, NULL, true))
                goto close;
        }
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2 && ! ls->h2_end_stream_emitted)
    {
        return waitForWireInput(t, l, ls);
    }

close:
    /* The wire is independent in HTTP/2-capable modes. A direct service
     * Finish instead propagates once on the current borrowed line. */
    if (ls->line != NULL)
        httpserverTransportClosePrevDirection(t, l, ls);
    return false;
}
