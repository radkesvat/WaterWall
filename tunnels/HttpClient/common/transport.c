#include "transport.h"

#include "loggers/network_logger.h"

bool httpclientSendBytesUp(tunnel_t *t, line_t *l, const void *data, uint32_t len)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(! httpclientCanSendUpstream(ls)))
    {
        return false;
    }

    if (len == 0)
    {
        return true;
    }

    buffer_pool_t *pool      = lineGetBufferPool(l);
    uint32_t       max_chunk = bufferpoolGetLargeBufferSize(pool);
    if (max_chunk == 0)
    {
        return false;
    }

    const uint8_t *ptr = (const uint8_t *) data;
    uint32_t       rem = len;

    while (rem > 0)
    {
        uint32_t chunk = min(rem, max_chunk);
        sbuf_t  *buf   = httpFrameBuffer(pool, chunk);

        sbufSetLength(buf, chunk);
        sbufWriteLarge(buf, ptr, chunk);

        tunnelNextUpstreamPayload(t, l, buf);

        if (UNLIKELY(! httpclientCanSendUpstream(ls)))
        {
            return false;
        }

        ptr += chunk;
        rem -= chunk;
    }

    return true;
}

bool httpclientSendRawUp(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf)
{
    if (UNLIKELY(! httpclientCanSendUpstream(ls)))
    {
        if (buf != NULL)
        {
            lineReuseBuffer(l, buf);
        }
        return false;
    }

    if (buf == NULL)
    {
        return true;
    }

    if (ls->runtime_proto == kHttpClientRuntimeHttp2)
    {
        return httpclientTransportSendHttp2DataFrame(t, l, ls, buf, false);
    }

    tunnelNextUpstreamPayload(t, l, buf);

    return httpclientCanSendUpstream(ls);
}

line_t *httpclientDownstreamTargetLine(httpclient_lstate_t *ls, line_t *fallback)
{
    if (ls->prev_finished)
        return NULL;
    if (ls->line_role == kHttpClientLineCarrier)
        return ls->application_line;
    if (ls->split_role == kHttpClientSplitRoleDownload && ls->split_main_line != NULL)
    {
        return ls->split_main_line;
    }
    return fallback;
}

bool httpclientForwardDownstreamPayload(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, sbuf_t *buf)
{
    if (ls->prev_finished)
    {
        lineReuseBuffer(l, buf);
        return true;
    }
    line_t *target = httpclientDownstreamTargetLine(ls, l);
    if (target != l && ! lineCanStartWork(target, t))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    tunnelPrevDownstreamPayload(t, target, buf);
    return true;
}

void httpclientTransportCloseBothDirections(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (tunnelFinishIsDeferred(t, l) || ! httpclientCloseDrainAllowed(ls) ||
        (! ls->h2_completed_response_reset &&
         (ls->h2_stream_failed || h2DataPendingBytes(&ls->h2_data) != 0 ||
          bufferqueueGetEntryCount(&ls->pending_up) != 0 || tunnelInputHasItem(t, l, true))))
        tunnelFailLine(t, l);
    else if (ls->line_role == kHttpClientLineCarrier)
        httpclientCarrierClose(t, l);
    else if (ls->line == l)
    {
        ls->prev_finished = true;
        ls->next_finished = true;
        tunnelCloseFrom(t, l);
    }
}

httpclient_upload_result_t httpclientTransportFlushPendingUp(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    const httpclient_tstate_t *ts = tunnelGetState(t);
    assert(httpclientUsesHttp2(ts));
    /* A yielded opening receive can still find a peer Close, even if the
     * upload queue is empty. It retries after the last accepted slice. */
    if (ls->pending_up_draining || ls->h2_stream_id <= 0 || (ts->websocket_enabled && ! ls->websocket_active))
        return kHttpClientUploadWaiting;
    if (ls->websocket_close_received)
        return kHttpClientUploadDrained; // Peer Close already discarded the startup queue.

    /* Only a detached carrier has its own startup queue. A direct
     * upload retains each original item in WW, including empty frames. */
    input_t *input          = ls->line_role == kHttpClientLineDirect ? tunnelInput(t, l, true) : NULL;
    ls->pending_up_draining = true;
    while (input ? inputHasItem(input) : bufferqueueGetEntryCount(&ls->pending_up) != 0)
    {
        sbuf_t *buf = input ? inputTake(input) : bufferqueuePopFront(&ls->pending_up);
        if (ts->websocket_enabled ? ! httpclientTransportSendWebSocketData(t, l, ls, buf)
                                  : ! httpclientTransportSendHttp2DataFrame(t, l, ls, buf, false))
            return kHttpClientUploadFailed;
    }
    ls->pending_up_draining = false;
    if (input)
        tunnelSetInputDrainable(t, l, true, false);
    return kHttpClientUploadDrained;
}
