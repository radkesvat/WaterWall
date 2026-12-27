#include "../common/transport.h"

#include "loggers/network_logger.h"

/* Finish decoding the current slice before taking another one. The receive
 * owner releases the unread suffix and closes on false. */
static bool processPayload(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->receive.websocket_body != NULL)
        return httpclientTransportDrainWebSocketDown(t, l, ls);

    sbuf_t                    *buf = httpReceiveTakeSlice(&ls->receive.active, lineGetBufferPool(l));
    const httpclient_tstate_t *ts = tunnelGetState(t);
    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        return httpclientSplitProcessDownstreamPayload(t, l, buf);

    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->response_complete)
    {
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpClient: ignoring bytes after the HTTP/1.1 response body");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        return true;
    }

    /* The owned carrier drains an HTTP/2 Close reply under its original deadline. */
    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        return httpclientTransportFeedHttp2Input(t, l, ls, buf);

    if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
    {
        /* Only a later slice of this same receive can arrive before
         * transparency. The last slice can still own a large allocation. */
        assert(bufferstreamIsEmpty(&ls->in_stream) && sbufGetLength(buf) <= kHttpReceiveSliceBytes);
        if (sbufGetAllocationCharge(buf) > kHttpClientHttp1NestedMaxCharge)
        {
            lineReuseBuffer(l, buf);
            LOGW("HttpClient: custom upgrade input limit exceeded");
            return false;
        }
        return httpclientForwardDownstreamPayload(t, l, ls, buf);
    }

    bufferstreamPush(&ls->in_stream, buf);
    if (ts->websocket_enabled && ls->websocket_active)
        return httpclientTransportDrainWebSocketDown(t, l, ls);

    if (! httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, ls))
        return false;
    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        return bufferstreamIsEmpty(&ls->in_stream) ||
               httpclientTransportFeedHttp2Input(t, l, ls, bufferstreamFullRead(&ls->in_stream));

    /* Completing an HTTP response leaves the transport open until Finish. */
    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->h1_headers_parsed)
        return httpclientTransportDrainHttp1Body(t, l, ls);
    return true;
}

static void rejectInput(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->h1_headers_parsed &&
        (ls->runtime_proto == kHttpClientRuntimeHttp1 || ls->runtime_proto == kHttpClientRuntimeUpgradedRaw))
        tunnelFailLine(t, l);
    else if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        httpclientSplitRejectInput(t, l);
    else
        httpclientTransportCloseBothDirections(t, l, ls);
}

static void drainReceive(httpclient_lstate_t *ls);

static void releaseReader(void *userdata)
{
    httpclient_lstate_t *ls = userdata;
    httpReceiveDone(&ls->receive, ls->tunnel, ls->line, false, releaseReader);
}

static void resumeReceive(void *userdata)
{
    httpclient_lstate_t *ls = userdata;
    if (! ls->split_retiring)
        drainReceive(ls);
}

void httpclientUpdateRead(httpclient_lstate_t *ls)
{
    const httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    const bool                 negotiating =
        ls->runtime_proto == kHttpClientRuntimeWaitUpgrade || (ts->websocket_enabled && ! ls->websocket_active);
    const bool control = negotiating || ls->prev_finished ||
                         (ls->runtime_proto == kHttpClientRuntimeHttp2 && h2DataPendingBytes(&ls->h2_data) != 0);
    httpReceiveControl(&ls->receive, ls->tunnel, ls->line, false, control, resumeReceive);
}

void httpclientReadPressure(tunnel_t *t, line_t *l, bool paused)
{
    const httpclient_lstate_t *ls   = lineGetState(l, t);
    line_t                    *wire = l;
    if (ls->line_role == kHttpClientLineApplication)
        wire = ls->carrier_line;
    else if (ls->split_role == kHttpClientSplitRoleMain)
        wire = ls->split_download_line;
    if (wire == NULL)
        return;

    httpclient_lstate_t *wire_ls = lineGetState(wire, t);
    httpReceivePressure(&wire_ls->receive, t, wire, false, paused, resumeReceive);
}

void httpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->split_retiring || ls->next_finished || sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }
    /* A peer Close can follow the handshake in the same delivery. */
    assert(ls->receive.active == NULL && ! ls->pending_up_draining);
    ls->receive.active            = buf;
    const httpclient_tstate_t *ts = tunnelGetState(t);
    ls->pending_up_draining       = httpclientUsesHttp2(ts) && ts->websocket_enabled && ! ls->websocket_active;
    drainReceive(ls);
}

static void drainReceive(httpclient_lstate_t *ls)
{
    tunnel_t       *t       = ls->tunnel;
    line_t         *l       = ls->line;
    http_receive_t *receive = &ls->receive;
    for (unsigned slices = 0;; ++slices)
    {
        line_t                     *target = httpclientDownstreamTargetLine(ls, l);
        const http_receive_result_t ready  = httpReceiveCheck(receive, t, l, target, false, slices, resumeReceive);
        if (ready == kHttpReceiveWaiting)
            return;
        if (ready == kHttpReceiveRejected)
        {
            tunnelFailLine(t, l);
            return;
        }
        if (! httpReceiveHasInput(receive))
            break;
        if (! processPayload(t, l, ls))
        {
            rejectInput(t, l, ls);
            return;
        }
        /* A Close can follow the 101, a fresh body or a resumed body.
         * HTTP/2 has its own drain for the final DATA and END_STREAM. */
        if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->websocket_close_received)
        {
            if (ls->next_finished)
                tunnelCompleteFinish(t, l);
            else
                tunnelCloseFrom(t, l);
            return;
        }
        size_t limit = kHttpReceiveStreamBytes;
        if (! httpReceiveSettle(&ls->in_stream, limit))
        {
            LOGW("HttpClient: closing connection: retained receive %s limit exceeded "
                 "(retained_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, charge_limit_bytes=%u)",
                 bufferstreamGetLength(&ls->in_stream) > limit ? "byte" : "storage charge",
                 bufferstreamGetLength(&ls->in_stream),
                 limit,
                 bufferstreamGetCharge(&ls->in_stream),
                 (unsigned) kHttpReceiveStreamCharge);
            rejectInput(t, l, ls);
            return;
        }
    }
    releaseReader(ls);
    if (ls->split_role == kHttpClientSplitRoleNone)
        httpclientUpdateRead(ls);
    if (ls->pending_up_draining)
    {
        ls->pending_up_draining = false;
        if (httpclientTransportFlushPendingUp(t, l, ls) == kHttpClientUploadFailed)
        {
            httpclientTransportCloseBothDirections(t, l, ls);
            return;
        }
    }
    /* A deferred wire EOF must reach close processing with uploads still gated. */
    else if (! ls->next_finished && ls->startup.owner != NULL && ! ls->startup.ready &&
             (ls->websocket_active || ls->runtime_proto == kHttpClientRuntimeUpgradedRaw))
    {
        if (! tunnelStartupOpen(&ls->startup, ! ls->websocket_active))
            httpclientTransportCloseBothDirections(t, l, ls);
        return;
    }
    httpclientProgressClose(t, l, ls);
}
