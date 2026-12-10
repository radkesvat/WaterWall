#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    httpclient_tstate_t *ts = tunnelGetState(t);

    if (ls->line_role == kHttpClientLineApplication)
    {
        httpclientApplicationFinish(t, l);
        return;
    }

    if (ls->split_role == kHttpClientSplitRoleMain)
    {
        httpclientSplitUpStreamFinish(t, l);
        return;
    }

    lineRef(l);

    ls->prev_finished = true;

    if (ts->websocket_enabled && ls->websocket_active)
    {
        if (! httpclientTransportSendWebSocketClose(t, l, ls))
        {
            goto failed;
        }

        if (ls->runtime_proto == kHttpClientRuntimeHttp2 &&
            ! httpclientTransportSendHttp2DataFrame(t, l, ls, NULL, true))
        {
            goto failed;
        }
    }
    else if (! ts->websocket_enabled && ls->runtime_proto == kHttpClientRuntimeHttp1 && ! ls->startup_in_progress)
    {
        if (! httpclientTransportSendHttp1FinalChunk(t, l))
        {
            goto failed;
        }
    }
    else if (! ts->websocket_enabled && ls->runtime_proto == kHttpClientRuntimeHttp2)
    {
        if (! httpclientTransportSendHttp2DataFrame(t, l, ls, NULL, true))
        {
            goto failed;
        }
    }

    httpclientLinestateDestroy(ls);
    tunnelNextUpStreamFinish(t, l);
    lineUnref(l);
    return;

failed:
    /* A wire Finish during final output makes that send fail. The close
     * helper settles the state and skips Finish toward the closed wire. */
    if (lineIsAlive(l))
    {
        httpclientTransportCloseNextDirection(t, l, ls);
    }
    lineUnref(l);
}
