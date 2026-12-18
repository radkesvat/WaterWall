#include "structure.h"

static void writeUpload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    const httpclient_tstate_t *ts = tunnelGetState(t);

    if (ls->websocket_close_received || ls->h2_stream_failed)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    /* A handshake can retain earlier input. An independent encoder call
     * can also append to its own backlog on a same-direction handoff. */
    assert(ls->runtime_proto != kHttpClientRuntimeUpgradedRaw);
    bool ok;
    if (ls->pending_up_draining || bufferqueueGetEntryCount(&ls->pending_up) != 0)
        ok = httpclientQueuePendingUp(l, ls, buf) && httpclientTransportFlushPendingUp(t, l, ls);
    else if (ts->websocket_enabled)
        ok = ls->websocket_active ? httpclientTransportSendWebSocketData(t, l, ls, buf)
                                  : httpclientQueuePendingUp(l, ls, buf);
    else if (ls->runtime_proto == kHttpClientRuntimeHttp1)
        ok = httpclientTransportSendHttp1ChunkedPayload(t, l, buf);
    else if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        ok = httpclientTransportSendHttp2DataFrame(t, l, ls, buf, false);
    else
        ok = httpclientQueuePendingUp(l, ls, buf);

    if (! ok)
        httpclientTransportCloseBothDirections(t, l, ls);
}

void httpclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpClientLineApplication)
    {
        /* Encoding is local work on the associated carrier's provider queue.
         * All actual wire deliveries go through the adjacent helper. */
        line_t *carrier = ls->carrier_line;
        if (carrier == NULL || ! lineCanStartWork(carrier, t))
        {
            lineReuseBuffer(l, buf);
            return;
        }
        writeUpload(t, carrier, buf);
        return;
    }
    if (ls->split_role == kHttpClientSplitRoleMain)
    {
        httpclientSplitUpStreamPayload(t, l, buf);
        return;
    }
    writeUpload(t, l, buf);
}
