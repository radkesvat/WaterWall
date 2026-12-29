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
    else if (ls->opening_receive_pending || bufferqueueGetEntryCount(&ls->pending_up) != 0 ||
             (ts->websocket_enabled ? ! ls->websocket_active : ls->h2_stream_id <= 0))
        ok = httpclientQueueCarrierUpload(l, ls, buf) &&
             httpclientTransportFlushPendingUp(t, l, ls) != kHttpClientUploadFailed;
    else if (ts->websocket_enabled)
        ok = httpclientTransportSendWebSocketData(t, l, ls, buf);
    else
        ok = httpclientTransportSendHttp2DataFrame(t, l, ls, buf, false);
    if (! ok)
        tunnelFailLine(t, l);
}

input_result_t httpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (ls->line_role == kHttpClientLineApplication)
    {
        /* The independent carrier can outlive the application. Hand its
         * encoder the accepted upload before the source may detach. */
        line_t *carrier = ls->carrier_line;
        if (! carrier || ! tunnelDispatchAdmitCallback(carrier, t))
            inputDrop(input);
        else
            writeUpload(t, carrier, inputTake(input));
    }
    else if (ls->split_role == kHttpClientSplitRoleMain)
        httpclientSplitUpstreamPayload(t, l, inputTake(input));
    else if (! httpclientUsesHttp2(tunnelGetState(t)))
        writeUpload(t, l, inputTake(input));
    else if (ls->websocket_close_received || ls->h2_stream_failed || tunnelOutputSealed(t, l, true))
        inputDrop(input);
    else
    {
        /* Direct HTTP/2 keeps startup bytes in WW. Only the return
         * direction can finish h2c or extended CONNECT negotiation. */
        const httpclient_upload_result_t result = httpclientTransportFlushPendingUp(t, l, ls);
        if (result == kHttpClientUploadWaiting)
            tunnelSetInputDrainable(t, l, true, true);
        else if (result == kHttpClientUploadFailed)
            tunnelFailLine(t, l);
    }
    return kInputReady;
}
