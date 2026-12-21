#include "structure.h"

#include "loggers/network_logger.h"

void httpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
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
        httpclientSplitUpstreamFinish(t, l);
        return;
    }

    ls->prev_finished = true;
    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && (! ts->websocket_enabled || ls->websocket_active))
    {
        if (ts->websocket_enabled)
            discard httpclientTransportSendWebSocketClose(t, l, ls);
        else
            discard httpclientTransportSendHttp1FinalChunk(t, l);
    }
    httpclientLinestateDestroy(ls);
    tunnelNextUpstreamFinish(t, l);
}
