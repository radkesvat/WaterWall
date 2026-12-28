#include "structure.h"
#include "tunnel_dispatch.h"

static void writeUpload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    const httpclient_tstate_t *ts = tunnelGetState(t);

    if (ls->websocket_close_received || ls->h2_stream_failed || tunnelOutputSealed(t, l, true))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    bool ok;
    if (! httpclientUsesHttp2(ts))
    {
        if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
        {
            tunnelNextUpstreamPayload(t, l, buf);
            return;
        }
        assert(ls->runtime_proto == kHttpClientRuntimeHttp1 && (! ts->websocket_enabled || ls->websocket_active));
        ok = ts->websocket_enabled ? httpclientTransportSendWebSocketData(t, l, ls, buf)
                                   : httpclientTransportSendHttp1ChunkedPayload(t, l, buf);
    }
    else if (ls->pending_up_draining || bufferqueueGetEntryCount(&ls->pending_up) != 0 ||
             (ts->websocket_enabled ? ! ls->websocket_active : ls->h2_stream_id <= 0))
        ok = httpclientQueuePendingUp(l, ls, buf) &&
             httpclientTransportFlushPendingUp(t, l, ls) != kHttpClientUploadFailed;
    else if (ts->websocket_enabled)
        ok = httpclientTransportSendWebSocketData(t, l, ls, buf);
    else
        ok = httpclientTransportSendHttp2DataFrame(t, l, ls, buf, false);
    if (! ok)
        tunnelFailLine(t, l);
}

void httpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpClientLineApplication)
    {
        /* Encoding is local work on the associated carrier's provider queue.
         * All actual wire deliveries go through the adjacent helper. */
        line_t *carrier = ls->carrier_line;
        if (carrier == NULL || ! tunnelDispatchAdmitCallback(carrier, t))
        {
            lineReuseBuffer(l, buf);
            return;
        }
        writeUpload(t, carrier, buf);
        return;
    }
    if (ls->split_role == kHttpClientSplitRoleMain)
    {
        httpclientSplitUpstreamPayload(t, l, buf);
        return;
    }
    writeUpload(t, l, buf);
}
