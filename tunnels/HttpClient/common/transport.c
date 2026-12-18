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

        tunnelNextUpStreamPayload(t, l, buf);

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

    tunnelNextUpStreamPayload(t, l, buf);

    return httpclientCanSendUpstream(ls);
}

static line_t *httpclientDownstreamTargetLine(httpclient_lstate_t *ls, line_t *fallback)
{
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
    tunnelPrevDownStreamPayload(t, target, buf);
    return true;
}

void httpclientTransportCloseBothDirections(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->line_role == kHttpClientLineCarrier)
        httpclientCarrierClose(t, l);
    else if (ls->line == l)
    {
        ls->prev_finished = true;
        ls->next_finished = true;
        tunnelCloseFrom(t, l, httpclientCleanupLine);
    }
}

bool httpclientTransportFlushPendingUp(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    httpclient_tstate_t *ts = tunnelGetState(t);

    if ((ts->websocket_enabled && (! ls->websocket_active || ls->websocket_close_received)) || ls->pending_up_draining)
    {
        return true;
    }

    /* Leave the entire backlog charged until this transport can accept it. */
    if (! ts->websocket_enabled &&
        ((ls->runtime_proto == kHttpClientRuntimeHttp2 && ls->h2_stream_id <= 0) ||
         (ls->runtime_proto != kHttpClientRuntimeHttp1 && ls->runtime_proto != kHttpClientRuntimeHttp2 &&
          ls->runtime_proto != kHttpClientRuntimeUpgradedRaw)))
        return true;

    ls->pending_up_draining = true;
    while (! ls->websocket_close_sent && bufferqueueGetEntryCount(&ls->pending_up) > 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&ls->pending_up);

        if (ts->websocket_enabled)
        {
            if (! httpclientTransportSendWebSocketData(t, l, ls, buf))
            {
                return false;
            }
        }
        else if (ls->runtime_proto == kHttpClientRuntimeUpgradedRaw)
        {
            if (! httpclientSendRawUp(t, l, ls, buf))
            {
                return false;
            }
        }
        else if (ls->runtime_proto == kHttpClientRuntimeHttp2)
        {
            if (! httpclientTransportSendHttp2DataFrame(t, l, ls, buf, false))
            {
                return false;
            }
        }
        else
        {
            assert(ls->runtime_proto == kHttpClientRuntimeHttp1);
            if (! httpclientTransportSendHttp1ChunkedPayload(t, l, buf))
                return false;
        }
    }

    ls->pending_up_draining = false;
    return true;
}
