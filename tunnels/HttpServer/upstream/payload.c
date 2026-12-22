#include "../common/transport.h"

#include "loggers/network_logger.h"

/* A protocol transition can leave an empty tail after consuming the header. */
static bool processHttp2(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, sbuf_t *buf)
{
    if ((buf != NULL && ! httpserverTransportFeedHttp2Input(t, l, ls, buf)) ||
        ! httpserverTransportFlushPendingDown(t, l, ls))
        return false;
    /* A peer Close can follow a yielded body in the DATA frame that set
     * END_STREAM. Check for a missing Close only after draining that frame. */
    return ls->next_finished || ! ls->websocket_active || ! ls->h2_request_finished ||
           ls->receive.websocket_body != NULL;
}

/* Finish decoding the current slice before taking another one. */
static bool processPayload(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->receive.websocket_body != NULL)
    {
        if (! httpserverTransportDrainWebSocketUp(t, l, ls))
            return false;
        return ls->runtime_proto == kHttpServerRuntimeHttp2 ? processHttp2(t, l, ls, NULL)
                                                            : ! ls->websocket_close_received;
    }

    sbuf_t                    *buf = httpReceiveTakeSlice(&ls->receive.active, lineGetBufferPool(l));
    const httpserver_tstate_t *ts = tunnelGetState(t);
    if (ts->verbose)
        LOGD("HttpServer: upstream payload runtime=%d len=%zu", ls->runtime_proto, sbufGetLength(buf));

    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw)
    {
        /* The preceding slice submitted the entire coalesced tail. */
        assert(bufferstreamIsEmpty(&ls->in_stream));
        if (sbufGetQueueCharge(buf) > kHttpServerUpgradeQueueChargeLimit)
        {
            lineReuseBuffer(l, buf);
            return false;
        }
        return httpserverForwardUpstreamPayload(t, l, ls, buf);
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
        return processHttp2(t, l, ls, buf);

    if (ts->websocket_enabled && ls->websocket_active)
    {
        bufferstreamPush(&ls->in_stream, buf);
        return httpserverTransportDrainWebSocketUp(t, l, ls) && ! ls->websocket_close_received &&
               httpserverTransportFlushPendingDown(t, l, ls);
    }

    if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ls->h1_request_finished)
    {
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpServer: ignoring bytes after the HTTP/1.1 request body");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        return true;
    }

    bufferstreamPush(&ls->in_stream, buf);
    if (! httpserverTransportDetectRuntimeProtocol(t, l, ls))
        return false;
    /* The HTTP/2 preface contains CRLF CRLF at byte 18. Do not let the
     * HTTP/1 parser consume it while we are waiting for all 24 bytes. */
    if (ls->runtime_proto == kHttpServerRuntimeUnknown)
        return true;
    if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ! httpserverTransportHandleHttp1RequestHeaderPhase(t, l, ls))
        return false;
    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        sbuf_t *input = bufferstreamIsEmpty(&ls->in_stream) ? NULL : bufferstreamFullRead(&ls->in_stream);
        return processHttp2(t, l, ls, input);
    }
    if (ls->runtime_proto == kHttpServerRuntimeHttp1 && ls->h1_headers_parsed &&
        ! httpserverTransportDrainHttp1RequestBody(t, l, ls))
        return false;
    return httpserverTransportFlushPendingDown(t, l, ls) && ! (ls->websocket_active && ls->websocket_close_received);
}

static bool drainReceivedInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls);

static void resumeReceive(void *userdata)
{
    httpserver_lstate_t *ls = userdata;
    if (lineCanStartWork(ls->line, ls->tunnel) && ls->split_close == kHttpServerSplitCloseNone)
        discard drainReceivedInput(ls->tunnel, ls->line, ls);
}

void httpserverReadPressure(tunnel_t *t, line_t *l, bool paused)
{
    const httpserver_lstate_t *ls   = lineGetState(l, t);
    line_t                    *wire = l;
    if (ls->line_role == kHttpServerLineService)
        wire = ls->wire_line;
    else if (ls->split_role == kHttpServerSplitRoleMain)
        wire = ls->split_upload_line;
    if (wire == NULL)
        return;

    httpserver_lstate_t *wire_ls = lineGetState(wire, t);
    httpReceivePressure(&wire_ls->receive, t, wire, true, paused, resumeReceive);
}

static bool drainReceivedInput(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    http_receive_t *receive = &ls->receive;
    for (unsigned slices = 0; ls->split_close == kHttpServerSplitCloseNone; ++slices)
    {
        line_t                     *target = httpserverUpstreamTargetLine(ls, l);
        const http_receive_result_t ready  = httpReceiveCheck(receive, t, l, target, true, slices, resumeReceive);
        if (ready == kHttpReceiveWaiting)
            return true;
        if (ready == kHttpReceiveRejected)
        {
            httpserverTransportCloseBothDirections(t, l, ls);
            return false;
        }
        if (! httpReceiveHasInput(receive))
        {
            httpReceiveDone(receive, t, l, true);
            break;
        }
        if (ls->split_role == kHttpServerSplitRoleUnknown || ls->split_role == kHttpServerSplitRoleUpload ||
            ls->split_role == kHttpServerSplitRoleDownload)
        {
            sbuf_t *slice = httpReceiveTakeSlice(&receive->active, lineGetBufferPool(l));
            if (! httpserverSplitProcessUpstreamPayload(t, l, slice))
                return false;
            if (ls->split_role == kHttpServerSplitRoleUpload && ls->h1_request_finished)
            {
                /* This transport carries one request. Release any trailing
                 * bytes now, even when the paired download outlives it. */
                bufferstreamEmpty(&ls->in_stream);
                if (receive->active != NULL)
                {
                    lineReuseBuffer(l, receive->active);
                    receive->active = NULL;
                }
            }
        }
        else if (! processPayload(t, l, ls))
        {
            httpserverTransportCloseBothDirections(t, l, ls);
            return false;
        }
        /* A delayed request can select HTTP/1, raw Upgrade or HTTP/2. Once
         * ready, finish the detached wire and let its existing deadline cover
         * any outstanding DATA credit. A queued sibling owns its own turn. */
        if (ls->line_role == kHttpServerLineWire && ls->next_finished && ls->split_close == kHttpServerSplitCloseNone &&
            httpserverRequestReady(ls))
        {
            if (ls->runtime_proto != kHttpServerRuntimeHttp2)
            {
                /* Framing can push a full startup response past the reverse
                 * FIFO limit. Reuse the independent wire close turn. */
                httpserverQueueClose(t, l, kHttpServerSplitCloseResponse);
                return true;
            }
            if (! httpserverFinishResponse(t, l))
                return false;
        }
        size_t limit = kHttpReceiveStreamBytes;
        if (ls->split_role == kHttpServerSplitRoleUpload && ls->h1_headers_parsed && ls->split_main_line == NULL)
        {
            httpserver_tstate_t *ts = tunnelGetState(t);
            limit = ts->no_split_upload_buffering_limit ? UINT32_MAX : (size_t) httpserverSplitWaitingLimit(l);
        }
        if (! httpReceiveSettle(&ls->in_stream, limit))
        {
            LOGW("HttpServer: closing connection: retained receive %s limit exceeded "
                 "(retained_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, charge_limit_bytes=%u)",
                 bufferstreamGetLength(&ls->in_stream) > limit ? "byte" : "storage charge",
                 bufferstreamGetLength(&ls->in_stream),
                 limit,
                 bufferstreamGetCharge(&ls->in_stream),
                 (unsigned) kHttpReceiveStreamCharge);
            httpserverTransportCloseBothDirections(t, l, ls);
            return false;
        }
    }
    if (ls->runtime_proto == kHttpServerRuntimeUpgradedRaw && ! httpserverTransportFlushPendingDown(t, l, ls))
    {
        httpserverTransportCloseBothDirections(t, l, ls);
        return false;
    }
    return true;
}

bool httpserverDrainSplitInput(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->receive.draining && ls->receive.active == NULL);
    if (bufferstreamIsEmpty(&ls->in_stream) || ls->h1_request_finished ||
        (ls->h1_body_mode != kHttpServerH1BodyChunked && ls->h1_body_remaining == 0))
    {
        /* Empty and bodyless requests can complete at pairing. */
        ls->receive.draining = false;
        if (ls->h1_request_finished)
            bufferstreamEmpty(&ls->in_stream);
        return httpserverTransportDrainHttp1RequestBody(t, l, ls);
    }
    /* The previously unmatched upload owns a separately budgeted prefix.
     * Give it the same cursor and pacing as one new wire delivery. */
    ls->receive.paired_prefix = true;
    ls->receive.active        = bufferstreamFullRead(&ls->in_stream);
    return drainReceivedInput(t, l, ls);
}

void httpserverResumeInput(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->receive.held)
        tunnelUnblockUpstreamPayload(t, l);
    if (ls->receive.draining)
        discard drainReceivedInput(t, l, ls);
}

void httpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->prev_finished || ls->split_role == kHttpServerSplitRoleMoved ||
        ls->split_close != kHttpServerSplitCloseNone || sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    assert(! ls->receive.draining && ls->receive.active == NULL);
    ls->receive.draining = true;
    ls->receive.active   = buf;
    discard drainReceivedInput(t, l, ls);
}
