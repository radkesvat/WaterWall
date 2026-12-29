#include "structure.h"

#include "loggers/network_logger.h"

/* On a paired upload, fail before detaching the service and download.
 * The normal Abort cleanup still needs those links. */
void httpserverFinishInput(httpserver_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    assert(! httpReceiveCanResume(&ls->receive));

    if (tunnelInputBytes(t, l, true) || ls->websocket_decoder.active || ls->receive.decoded ||
        (ls->runtime_proto == kHttpServerRuntimeHttp2 && ls->receive.h2_length_bytes) ||
        (ls->h1_body_mode == kHttpServerH1BodyContentLen && ls->h1_body_remaining != 0) ||
        (ls->h1_body_mode == kHttpServerH1BodyChunked && ! ls->h1_request_finished))
    {
        LOGW("HttpServer: request stream ended before the HTTP message was complete");
        tunnelFailLine(t, l);
        return;
    }

    if (ls->split_role == kHttpServerSplitRoleUpload)
        httpserverSplitUpstreamFinish(t, l);
    if (tunnelFinishIsDeferred(t, l))
        tunnelCompleteFinish(t, l);
}

void httpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_role == kHttpServerSplitRoleUnknown && tunnelInputBytes(t, l, true))
    {
        tunnelFailLine(t, l);
        return;
    }
    /* Only a paired upload has a service waiting for a request body. */
    if (ls->split_role != kHttpServerSplitRoleNone &&
        (ls->split_role != kHttpServerSplitRoleUpload || ! ls->split_main_line))
    {
        httpserverSplitUpstreamFinish(t, l);
        return;
    }

    ls->prev_finished = true;
    if (httpReceiveCanResume(&ls->receive))
        tunnelDeferFinish(t, l);
    else
        httpserverFinishInput(ls);
}
