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

    /* Finish on this borrowed line cannot wait for the active writer to
     * return. Settle its remaining input before the terminal chunk or Close. */
    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ! ls->startup_in_progress &&
        (! ts->websocket_enabled || ls->websocket_active))
    {
        if (! httpclientTransportDrainHttp1Upload(t, l, ls))
            goto failed;
        const bool sent = ts->websocket_enabled ? httpclientTransportSendWebSocketClose(t, l, ls)
                                                : httpclientTransportSendHttp1FinalChunk(t, l);
        if (! sent)
            goto failed;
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
