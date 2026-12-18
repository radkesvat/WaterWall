#include "../common/transport.h"

#include "loggers/network_logger.h"

/* Every parser consumes its slice. The receive owner releases the unread
 * suffix and closes on false, before any further use of the line state. */
static bool processPayload(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf)
{
    const httpclient_tstate_t *ts = tunnelGetState(t);
    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        return httpclientSplitProcessDownStreamPayload(t, l, buf);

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
        return httpclientTransportDrainWebSocketDown(t, l, ls) && ! ls->websocket_close_received;

    if (! httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, ls))
        return false;
    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        return bufferstreamIsEmpty(&ls->in_stream) ||
               httpclientTransportFeedHttp2Input(t, l, ls, bufferstreamFullRead(&ls->in_stream));

    /* Completing an HTTP response leaves the transport open until Finish. */
    if (ls->runtime_proto == kHttpClientRuntimeHttp1 && ls->h1_headers_parsed &&
        ! httpclientTransportDrainHttp1Body(t, l, ls))
        return false;
    return ! (ts->websocket_enabled && ls->websocket_active && ls->websocket_close_received);
}

static void rejectInput(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->split_role == kHttpClientSplitRoleUpload || ls->split_role == kHttpClientSplitRoleDownload)
        httpclientSplitRejectInput(t, l);
    else
        httpclientTransportCloseBothDirections(t, l, ls);
}

void httpclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->split_retiring || ls->next_finished)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    buffer_pool_t          *pool   = lineGetBufferPool(l);

    /* A WebSocket handshake and peer Close may share one delivery across
     * several receive slices. Keep uploads behind the startup queue
     * until all of that input has been decoded. */
    const httpclient_tstate_t *ts                = tunnelGetState(t);
    const bool                 opening_websocket = ts->websocket_enabled && ! ls->websocket_active;
    if (opening_websocket)
    {
        assert(! ls->pending_up_draining);
        ls->pending_up_draining = true;
    }

    while (buf != NULL)
    {
        sbuf_t *slice = httpReceiveTakeSlice(&buf, pool);
        if (! processPayload(t, l, ls, slice))
        {
            if (buf != NULL)
                bufferpoolReuseBuffer(pool, buf);
            rejectInput(t, l, ls);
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
            if (buf != NULL)
                bufferpoolReuseBuffer(pool, buf);
            rejectInput(t, l, ls);
            return;
        }
    }
    if (opening_websocket)
    {
        ls->pending_up_draining = false;
        if (ls->websocket_active && ! httpclientTransportFlushPendingUp(t, l, ls))
        {
            httpclientTransportCloseBothDirections(t, l, ls);
            return;
        }
    }
    else if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
    {
        assert(ls->session == NULL && contextqueueLen(&ls->events_down) == 0);
        assert(bufferstreamIsEmpty(&ls->in_stream) && bufferqueueGetEntryCount(&ls->pending_up) == 0);
        assert(! ls->prev_finished && ! ls->next_finished);
        tunnelMakeTransparent(t, l, httpclientCleanupLine);
        return;
    }
    httpclientProgressClose(t, l, ls);
}
