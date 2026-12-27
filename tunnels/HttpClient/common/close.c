#include "structure.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

/* A retained HTTP/2 session can outlive the application. Only its
 * detached upload has a deadline outside WW's closing-line table. */
static void uploadExpired(close_drain_t *drain)
{
    httpclient_lstate_t *ls = container_of(drain, httpclient_lstate_t, detached_upload);
    LOGW("HttpClient: detached upload timed out");
    tunnelFailLine(ls->tunnel, ls->line);
}

bool httpclientCloseDrainAllowed(httpclient_lstate_t *ls)
{
    return ! ls->h2_error_goaway &&
           (! closeDrainIsActive(&ls->detached_upload) || closeDrainTimeRemaining(&ls->detached_upload) != 0);
}

static line_t *detachApplication(httpclient_lstate_t *ls)
{
    h2OutputDetachSource(&ls->h2_output);
    line_t *application = ls->application_line;
    ls->prev_finished   = true;
    if (application)
    {
        httpclient_lstate_t *app = lineGetState(application, ls->tunnel);
        app->carrier_line        = NULL;
        ls->application_line     = NULL;
    }
    httpclientUpdateRead(ls);
    if (ls->receive.paused)
        httpclientReadPressure(ls->tunnel, ls->line, false);
    return application;
}

void httpclientCloseDetachedApplication(tunnel_t *t, line_t *application)
{
    /* A departed carrier or split pair cannot consume the upload or wake
     * its gate. Cancel parked input before the ordered cross-line close,
     * without committing a delivery to the detached transport. */
    tunnelDiscardInput(t, application, true);
    tunnelCloseFrom(t, application);
}

void httpclientPeerClose(httpclient_lstate_t *ls)
{
    tunnel_t *t   = ls->tunnel;
    line_t   *l   = ls->line;
    line_t   *app = detachApplication(ls);
    /* Start the line deadline before the first reply byte. A detached
     * upload keeps its earlier independent bound until this session ends. */
    if (! tunnelFinishIsDeferred(t, l))
        tunnelCloseSide(t, l, false);
    if (app)
        httpclientCloseDetachedApplication(t, app);
    else
        tunnelDiscardInput(t, l, true);
}

static httpclient_upload_result_t finishUpload(httpclient_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    if (! httpclientCloseDrainAllowed(ls) || ls->h2_stream_failed)
        return kHttpClientUploadFailed;
    if (! ls->h2_request_headers_sent)
        return kHttpClientUploadWaiting;
    const httpclient_upload_result_t pending = httpclientTransportFlushPendingUp(t, l, ls);
    if (pending != kHttpClientUploadDrained)
        return pending;

    const httpclient_tstate_t *ts = tunnelGetState(t);
    if (! ls->fin_sent)
    {
        ls->fin_sent = true;
        if (! (ts->websocket_enabled ? httpclientTransportSendWebSocketClose(t, l, ls)
                                     : httpclientTransportSendHttp2DataFrame(t, l, ls, NULL, true)))
            return kHttpClientUploadFailed;
    }
    return ls->h2_end_stream_emitted && h2OutputDelivered(&ls->h2_output) ? kHttpClientUploadDrained
                                                                          : kHttpClientUploadWaiting;
}

void httpclientApplicationFinish(tunnel_t *t, line_t *application)
{
    httpclient_lstate_t *ls = lineGetState(application, t);
    if (ls->line_role == kHttpClientLineApplication)
    {
        line_t *carrier = ls->carrier_line;
        if (! carrier)
            return;
        ls = lineGetState(carrier, t);
        discard detachApplication(ls);
        if (! tunnelDispatchAdmitCallback(carrier, t))
            return;
        closeDrainBegin(&ls->detached_upload, NULL, uploadExpired);
        if (! closeDrainArm(&ls->detached_upload, getWorkerLoop(lineGetWID(carrier))))
        {
            tunnelFailLine(t, carrier);
            return;
        }
        httpclientProgressClose(t, carrier, ls);
        return;
    }

    discard detachApplication(ls);
    switch (finishUpload(ls))
    {
    case kHttpClientUploadWaiting:
        tunnelDeferFinish(t, application);
        break;
    case kHttpClientUploadFailed:
        tunnelFailLine(t, application);
        break;
    case kHttpClientUploadDrained:
        break;
    }
}

void httpclientProgressClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->next_finished && tunnelFinishIsDeferred(t, l))
    {
        if (! httpReceiveHasInput(&ls->receive))
            httpclientFinishInput(ls);
        return;
    }
    if (! ls->prev_finished || (! tunnelFinishIsDeferred(t, l) && ! closeDrainIsActive(&ls->detached_upload)))
        return;

    switch (finishUpload(ls))
    {
    case kHttpClientUploadWaiting:
        return;
    case kHttpClientUploadFailed:
        tunnelFailLine(t, l);
        return;
    case kHttpClientUploadDrained:
        if (tunnelFinishIsDeferred(t, l))
            tunnelCompleteFinish(t, l);
        else if (! nghttp2_session_want_read(ls->session) && ! nghttp2_session_want_write(ls->session))
            httpclientCarrierClose(t, l);
        else
            closeDrainEnd(&ls->detached_upload); // A healthy stay-alive session still serves PING.
        return;
    }
}
