#include "structure.h"

/* A writer can emit END_STREAM before the final piece reaches the wire.
 * Its retained wake will check this same obligation after settlement. */
void httpserverProgressClose(httpserver_lstate_t *ls)
{
    if (! tunnelFinishIsDeferred(ls->tunnel, ls->line))
        return;
    if (ls->prev_finished)
    {
        if (! httpReceiveHasInput(&ls->receive))
            httpserverFinishInput(ls);
    }
    else if (ls->h2_end_stream_emitted && h2OutputDelivered(&ls->h2_output))
        tunnelCompleteFinish(ls->tunnel, ls->line);
}

static bool finishResponse(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->websocket_active)
        return httpserverTransportSendWebSocketClose(t, l, ls);
    if (ls->runtime_proto == kHttpServerRuntimeHttp1)
    {
        if (! ls->h1_response_headers_sent && ! httpserverTransportSendHttp1ResponseHeaders(t, l))
            return false;
        return httpserverTransportSendHttp1FinalChunk(t, l);
    }
    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        ls->fin_sent = true;
        if (! ls->h2_response_headers_sent)
            return httpserverTransportSubmitHttp2ResponseHeaders(t, l, ls, true);
        return httpserverTransportSendHttp2DataFrame(t, l, ls, NULL, true);
    }
    return true; // Raw upgrade.
}

void httpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpServerSplitRoleMain)
    {
        httpserverSplitDownstreamFinish(t, l);
        return;
    }

    assert(ls->service_started);
    ls->next_finished = true;
    h2OutputDetachSource(&ls->h2_output);
    httpserverUpdateRead(ls);
    if (! finishResponse(t, l, ls))
    {
        tunnelFailLine(t, l);
        return;
    }
    if (ls->runtime_proto == kHttpServerRuntimeHttp2 &&
        (! ls->h2_end_stream_emitted || ! h2OutputDelivered(&ls->h2_output)))
        tunnelDeferFinish(t, l);
}
