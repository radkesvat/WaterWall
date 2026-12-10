#include "structure.h"

#include "loggers/network_logger.h"

static void failAndCloseDownStream(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (lineIsAlive(l))
    {
        httpserverTransportCloseBothDirections(t, l, ls);
    }
}

void httpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    buffer_pool_t       *pool = lineGetBufferPool(l);
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserver_tstate_t *ts = tunnelGetState(t);

    if (ls->line_role == kHttpServerLineService)
    {
        line_t *wire = ls->wire_line;
        if (wire == NULL)
        {
            bufferpoolReuseBuffer(pool, buf);
            return;
        }
        lineRef(wire);
        httpserverTunnelDownStreamPayload(t, wire, buf);
        lineUnref(wire);
        return;
    }

    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownStreamPayload(t, l, buf);
        return;
    }

    lineRef(l);

    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        httpserverTransportQueueUpgradePayload(t, l, buf, false);
        if (lineIsAlive(l) && ls->line != NULL && ! ls->receive.draining && ! ls->pending_down_draining &&
            ! httpserverTransportFinishCustomUpgrade(t, l, ls))
            failAndCloseDownStream(t, l, ls);
        lineUnref(l);
        return;
    }

    if (ls->pending_down_draining || bufferqueueGetEntryCount(&ls->pending_down) != 0)
    {
        if (! httpserverTransportQueuePendingDown(l, ls, buf) || ! httpserverTransportFlushPendingDown(t, l, ls))
            failAndCloseDownStream(t, l, ls);
        lineUnref(l);
        return;
    }

    if (ts->websocket_enabled)
    {
        if (! ls->websocket_active)
        {
            if (! httpserverTransportQueuePendingDown(l, ls, buf))
                failAndCloseDownStream(t, l, ls);
            lineUnref(l);
            return;
        }

        if (ls->runtime_proto == kHttpServerRuntimeHttp2 && ! ls->h2_response_headers_sent)
        {
            if (! httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, false))
            {
                bufferpoolReuseBuffer(pool, buf);
                failAndCloseDownStream(t, l, ls);
                lineUnref(l);
                return;
            }
        }

        if (! httpserverTransportSendWebSocketData(t, l, ls, buf, 0x2))
        {
            failAndCloseDownStream(t, l, ls);
            lineUnref(l);
            return;
        }
        lineUnref(l);
        return;
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp1)
    {
        if (! ls->h1_headers_parsed)
        {
            if (! httpserverTransportQueuePendingDown(l, ls, buf))
                failAndCloseDownStream(t, l, ls);
            lineUnref(l);
            return;
        }

        if (! ls->h1_response_headers_sent)
        {
            if (! httpserverTransportSendHttp1ResponseHeaders(t, l))
            {
                bufferpoolReuseBuffer(pool, buf);
                failAndCloseDownStream(t, l, ls);
                lineUnref(l);
                return;
            }
            ls->h1_response_headers_sent = true;
        }

        if (! httpserverTransportSendHttp1ChunkedPayload(t, l, buf))
        {
            failAndCloseDownStream(t, l, ls);
            lineUnref(l);
            return;
        }
        lineUnref(l);
        return;
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        if (ls->h2_stream_id <= 0)
        {
            if (! httpserverTransportQueuePendingDown(l, ls, buf))
                failAndCloseDownStream(t, l, ls);
            lineUnref(l);
            return;
        }

        if (! ls->h2_response_headers_sent)
        {
            if (! httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, false))
            {
                bufferpoolReuseBuffer(pool, buf);
                failAndCloseDownStream(t, l, ls);
                lineUnref(l);
                return;
            }
        }

        if (! httpserverTransportSendHttp2DataFrame(t, l, ls, buf, false))
        {
            failAndCloseDownStream(t, l, ls);
            lineUnref(l);
            return;
        }
        lineUnref(l);
        return;
    }

    if (! httpserverTransportQueuePendingDown(l, ls, buf))
        failAndCloseDownStream(t, l, ls);
    lineUnref(l);
}
