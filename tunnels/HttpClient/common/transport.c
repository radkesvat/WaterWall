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

        /* Source Finish may arrive during the final request-header handoff.
         * Keep the writer guard for nested input, but only a partial header
         * still precludes synchronous completion on the borrowed line. */
        if (ls->startup_in_progress && rem == chunk && ls->line_role == kHttpClientLineDirect &&
            ls->split_role == kHttpClientSplitRoleNone)
            ls->startup_in_progress = false;

        if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf))
        {
            return false;
        }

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

    if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf))
    {
        return false;
    }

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
    if (! lineIsAlive(target))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    bool target_alive = lineCallWithRefWithBuf(target, tunnelPrevDownStreamPayload, t, buf);
    if (! lineIsAlive(l) || ! httpclientLinestateIsActive(ls))
        return false;
    /* The application can close while its independently owned carrier remains live. */
    return (ls->line_role == kHttpClientLineCarrier && ls->prev_finished) ||
           (target_alive && httpclientDownstreamTargetLine(ls, l) == target && ! ls->prev_finished);
}

static void httpclientTransportCloseDirections(tunnel_t *t, line_t *l, httpclient_lstate_t *ls, bool close_prev)
{
    /*
     * A failed transport operation can mean a re-entrant Finish already
     * destroyed the state while leaving the owner line alive. In that case the
     * callback that received Finish owns propagation; reflecting another
     * Finish from this unwinding failure path would violate the closed side.
     */
    if (UNLIKELY(! httpclientLinestateIsActive(ls)))
    {
        return;
    }

    lineRef(l);

    bool send_next = ! ls->next_finished;
    bool send_prev = close_prev && ! ls->prev_finished;

    ls->next_finished     = true;
    ls->prev_finished     = true;
    ls->response_complete = true;

    httpclientLinestateDestroy(ls);

    if (send_next)
    {
        tunnelNextUpStreamFinish(t, l);
    }

    if (lineIsAlive(l) && send_prev)
    {
        tunnelPrevDownStreamFinish(t, l);
    }

    lineUnref(l);
}

void httpclientTransportCloseBothDirections(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->line_role == kHttpClientLineCarrier)
    {
        httpclientCarrierClose(t, l);
        return;
    }
    httpclientTransportCloseDirections(t, l, ls, true);
}

void httpclientTransportCloseNextDirection(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    assert(ls->line_role != kHttpClientLineCarrier);
    httpclientTransportCloseDirections(t, l, ls, false);
}

bool httpclientTransportFlushPendingUp(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    httpclient_tstate_t *ts = tunnelGetState(t);

    if ((ts->websocket_enabled && (! ls->websocket_active || ls->websocket_close_received)) ||
        ls->h1_write_in_progress || ls->pending_up_draining)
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
