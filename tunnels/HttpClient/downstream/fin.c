#include "structure.h"

#include "loggers/network_logger.h"

/* Only the drained parser can distinguish a short body from a final
 * slice that was still waiting for the application at wire EOF. */
void httpclientFinishInput(httpclient_lstate_t *ls)
{
    tunnel_t                  *t  = ls->tunnel;
    line_t                    *l  = ls->line;
    const httpclient_tstate_t *ts = tunnelGetState(t);
    assert(! httpReceiveCanResume(&ls->receive));

    if (tunnelInputBytes(t, l, false) || ls->websocket_decoder.active || ls->receive.decoded ||
        (ls->runtime_proto == kHttpClientRuntimeHttp2 && ls->receive.h2_length_bytes) ||
        (ls->h1_body_mode == kHttpClientH1BodyContentLen && ls->h1_body_remaining != 0) ||
        (ls->h1_body_mode == kHttpClientH1BodyChunked && ! ls->response_complete))
    {
        LOGE("HttpClient: response stream ended before the HTTP message was complete");
        tunnelFailLine(t, l);
        return;
    }

    if (ls->line_role == kHttpClientLineCarrier)
        httpclientCarrierFinish(t, l);
    else if (ls->split_role == kHttpClientSplitRoleDownload)
        httpclientSplitDownstreamFinish(t, l);
    else if (! ts->websocket_enabled && ((ls->runtime_proto == kHttpClientRuntimeHttp1 && ! ls->h1_headers_parsed) ||
                                         (ls->runtime_proto == kHttpClientRuntimeHttp2 && ! ls->response_complete)))
        LOGE("HttpClient: response stream ended before the HTTP message was complete");

    if (tunnelFinishIsDeferred(t, l))
        tunnelCompleteFinish(t, l);
}

void httpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_retiring)
    {
        httpclientSplitDownstreamFinish(t, l);
        return;
    }

    ls->next_finished = true;
    if (httpReceiveCanResume(&ls->receive))
        tunnelDeferFinish(t, l);
    else
        httpclientFinishInput(ls);
}
