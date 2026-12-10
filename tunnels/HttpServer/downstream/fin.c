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

    lineRef(l);

    ls->next_finished      = true;
    ls->finish_dispatching = true;

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        httpserverStartCloseDrain(ls);
    }

    if (! httpserverTransportFlushPendingDown(t, l, ls))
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

        if (ls->runtime_proto == kHttpServerRuntimeHttp2 && ! ls->fin_sent)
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
        ls->finish_dispatching = false;
        if (! httpserverArmCloseDrain(ls))
        {
            failAndCloseD(t, l, ls);
        }
        else if (ls->service_read_paused)
        {
            /* WINDOW_UPDATE may be waiting behind the retired service's
             * read hold. Resume can finish or cancel this drain inline. */
            ls->service_read_paused = false;
            tunnelPrevDownStreamResume(t, l);
        }
        lineUnref(l);
        return;
    }

    /* A wire Finish during final output takes the failure path above. */
    httpserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}
