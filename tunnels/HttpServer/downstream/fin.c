#include "structure.h"

#include "loggers/network_logger.h"

static void failAndCloseD(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (! lineIsAlive(l) || ls->line == NULL)
    {
        return;
    }

    httpserverTransportClosePrevDirection(t, l, ls);
}

static void waitForWireInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    ls->finish_dispatching = false;
    /* Opening HEADERS and later WINDOW_UPDATE share one fixed deadline. */
    if (ls->close_drain_timer == NULL && ! httpserverArmCloseDrain(ls))
    {
        failAndCloseD(t, l, ls);
    }
    else if (ls->service_read_paused)
    {
        /* Resume can finish or cancel this drain inline. */
        ls->service_read_paused = false;
        tunnelPrevDownStreamResume(t, l);
    }
}

void httpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpServerLineService)
    {
        httpserverServiceFinish(t, l);
        return;
    }
    httpserverFinishResponse(t, l);
}

void httpserverFinishResponse(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserver_tstate_t *ts = tunnelGetState(t);

    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownStreamFinish(t, l);
        return;
    }

    if (ls->finish_dispatching)
    {
        /* Wire input can observe END_STREAM during its final write and
         * invoke this continuation before the active Finish returns. */
        return;
    }

    /* A control frame may advance only part of a blocked final provider. */
    if (ls->fin_sent && ! ls->h2_end_stream_emitted && ls->close_drain_timer != NULL)
        return;

    lineRef(l);

    ls->next_finished      = true;
    ls->finish_dispatching = true;

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        httpserverStartCloseDrain(ls);
    }

    /* The backend can send a greeting and close before the client opens
     * the request. Keep accepted bytes on the independent wire only. */
    if (httpserverWireWaitingForRequest(ls))
    {
        waitForWireInput(t, l, ls);
        lineUnref(l);
        return;
    }

    /* A direct HTTP/1 owner must receive Finish before we return. Take over
     * the suspended writer at the next complete chunk, ahead of the FIFO. */
    const bool nested_write = ls->line_role == kHttpServerLineDirect && ls->runtime_proto == kHttpServerRuntimeHttp1 &&
                              ls->pending_down_draining;
    const bool drained =
        nested_write ? httpserverTransportDrainResponseBody(t, l, ls) : httpserverTransportFlushPendingDown(t, l, ls);
    if (! drained)
    {
        failAndCloseD(t, l, ls);
        lineUnref(l);
        return;
    }

    if (ts->websocket_enabled && ls->websocket_active)
    {
        if (! httpserverTransportSendWebSocketClose(t, l, ls))
        {
            failAndCloseD(t, l, ls);
            lineUnref(l);
            return;
        }
    }
    else if (ls->runtime_proto == kHttpServerRuntimeHttp1)
    {
        if (! ls->h1_response_headers_sent)
        {
            if (! httpserverTransportSendHttp1ResponseHeaders(t, l))
            {
                failAndCloseD(t, l, ls);
                lineUnref(l);
                return;
            }
            ls->h1_response_headers_sent = true;
        }

        if (! httpserverTransportSendHttp1FinalChunk(t, l))
        {
            failAndCloseD(t, l, ls);
            lineUnref(l);
            return;
        }
    }
    else if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        if (! ls->h2_response_headers_sent)
        {
            if (! httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, true))
            {
                failAndCloseD(t, l, ls);
                lineUnref(l);
                return;
            }
            ls->fin_sent = true;
        }
        else if (! ls->fin_sent)
        {
            ls->fin_sent = true;
            if (! httpserverTransportSendHttp2DataFrame(t, l, ls, NULL, true))
            {
                failAndCloseD(t, l, ls);
                lineUnref(l);
                return;
            }
        }
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2 && ! ls->h2_end_stream_emitted)
    {
        waitForWireInput(t, l, ls);
        lineUnref(l);
        return;
    }

    /* A wire Finish during final output takes the failure path above. */
    httpserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}
