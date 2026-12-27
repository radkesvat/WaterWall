#include "internal.h"
#include "loggers/network_logger.h"

static bool bodyRange(const hpc_lstate_t *ls, size_t n)
{
    return ! ls->carry_length && ! ls->body.reject_data &&
           (ls->body.kind == kHpsBodyEof ||
            ((ls->body.kind == kHpsBodyFixed || (ls->body.kind == kHpsBodyChunked && ls->body.chunk_phase == 1)) &&
             n <= ls->body.remaining));
}
static void advanceBody(hpc_lstate_t *ls, size_t n)
{
    if (ls->body.kind == kHpsBodyEof)
        return;
    ls->body.remaining -= n;
    if (! ls->body.remaining)
    {
        if (ls->body.kind == kHpsBodyFixed)
            ls->body.kind = kHpsBodyDone;
        else
            ls->body.chunk_phase = 2;
    }
}

void httpproxyclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    size_t        n  = sbufGetLength(b);
    if (! hpcAllowed(t, l) || ! n)
    {
        lineReuseBuffer(l, b);
        return;
    }
    if (n > kHpcDeliveryLimit)
    {
        LOGW("HttpProxyClient: closing connection: response delivery limit exceeded "
             "(incoming_bytes=%zu, limit_bytes=%u)",
             n,
             (unsigned) kHpcDeliveryLimit);
        goto close;
    }
    ls->progress_at = hpcNow(l);
    if (ls->accepted && (ts->connect || bodyRange(ls, n)))
    {
        if (! ts->connect)
            advanceBody(ls, n);
        goto deliver;
    }
    /* Only parsing inputs materialize. One transient complete input is bounded
     * by the delivery cap, independent of ordinary pool tier geometry. */
    b = sbufEnsureOrdinary(lineGetBufferPool(l), b);
    /* The current flow frame owns the only parsing input. Keep the
     * per-input storage limit without reserving it against another queue. */
    if (sbufGetQueueCharge(b) > kHpcDeliveryLimit)
        goto close;
    while (sbufGetLength(b))
    {
        if (! ls->accepted)
        {
            if (! ls->header_started)
            {
                ls->header_started = true;
                ls->header_at      = ls->progress_at;
            }
            assert(ls->carry_length < ts->max_header);
            ls->carry[ls->carry_length++] = *(const char *) sbufGetRawPtr(b);
            sbufShiftRight(b, 1);
            size_t length = ls->carry_length;
            if (! ls->status_line_done)
            {
                if (length > kHpsRequestLineLimit + 2)
                {
                    LOGW("HttpProxyClient: closing connection: response status-line limit exceeded "
                         "(status_line_bytes=%zu, protocol_limit_bytes=%u)",
                         length,
                         (unsigned) (kHpsRequestLineLimit + 2));
                    goto close;
                }
                ls->status_line_done = ls->carry[length - 1] == '\n';
            }
            if (length < 4 || memoryCompare(ls->carry + length - 4, "\r\n\r\n", 4))
            {
                if (length == ts->max_header)
                {
                    LOGW("HttpProxyClient: closing connection: incomplete response header reached max-header-bytes "
                         "(header_bytes=%zu, max_header_bytes=%u)",
                         length,
                         ts->max_header);
                    goto close;
                }
                continue;
            }
            ls->carry[length] = 0;
            ls->saved_header  = memoryAllocate(length + 1);
            memoryCopy(ls->saved_header, ls->carry, length + 1);
            hp_response_context_t context = ts->connect                           ? kHpResponseToConnect
                                            : ! stringCompare(ts->method, "HEAD") ? kHpResponseToHead
                                                                                  : kHpResponseOrdinary;
            unsigned              error   = hpParseResponse(ls->saved_header, length, context, &ls->response);
            ls->carry_length              = 0;
            ls->header_started = ls->status_line_done = false;
            if (error)
                goto close;
            if (ls->response.status < 200)
            {
                memoryFree(ls->saved_header);
                ls->saved_header = NULL;
                ls->response     = (hps_header_t) {0};
                if (++ls->informational > kHpsInformationalLimit)
                {
                    LOGW("HttpProxyClient: closing connection: informational response limit exceeded "
                         "(responses=%u, protocol_limit=%u)",
                         ls->informational,
                         (unsigned) kHpsInformationalLimit);
                    goto close;
                }
                continue;
            }
            if (ls->response.status >= 300)
            {
                LOGW("HttpProxyClient: closing connection: proxy rejected request (response_status=%u)",
                     ls->response.status);
                goto close;
            }
            ls->accepted = true;
            ls->body     = ls->response.body;
            if (ts->connect)
            {
                hpcReleaseResponseStorage(ls);
                if (! tunnelStartupOpen(&ls->startup, false))
                    goto close;
                if (ls->read_paused && tunnelCanSend(t, l, false))
                    tunnelNextUpstreamPause(t, l);
            }
            else if (ls->body.kind == kHpsBodyDone)
                goto close;
            continue;
        }
        size_t available = sbufGetLength(b);
        if (ts->connect || bodyRange(ls, available))
        {
            if (! ts->connect)
                advanceBody(ls, available);
            goto deliver;
        }
        assert(ls->body.kind != kHpsBodyDone);
        bool data = ls->body.kind == kHpsBodyEof || ls->body.kind == kHpsBodyFixed ||
                    (ls->body.kind == kHpsBodyChunked && ls->body.chunk_phase == 1);
        size_t used = 0;
        bool   emit = false;
        int    result;
        if (data)
        {
            result = hpsBodyStep(&ls->body, sbufGetRawPtr(b), available, true, &ls->response, &used, &emit);
            if (result <= 0 || ! used)
                goto close;
            sbuf_t *out = hpcBuffer(l, used);
            memoryCopy(sbufGetMutablePtr(out), sbufGetRawPtr(b), used);
            sbufSetLength(out, used);
            sbufShiftRight(b, used);
            tunnelPrevDownstreamPayload(t, l, out);
            if (ls->body.kind == kHpsBodyDone)
                goto close;
        }
        else
        {
            size_t limit = ls->body.chunk_phase == 3   ? kHpsTrailerLimit
                           : ls->body.chunk_phase == 2 ? 2
                                                       : kHpsChunkLineLimit;
            assert(ls->carry_length < limit);
            ls->carry[ls->carry_length++] = *(const char *) sbufGetRawPtr(b);
            sbufShiftRight(b, 1);
            size_t length = ls->carry_length;
            if (ls->carry[length - 1] != '\n' && length < limit)
                continue;
            result =
                hpsBodyStep(&ls->body, (const unsigned char *) ls->carry, length, true, &ls->response, &used, &emit);
            if (result <= 0 || used != length)
                goto close;
            ls->carry_length = 0;
            if (ls->body.kind == kHpsBodyDone)
                goto close;
        }
    }
    lineReuseBuffer(l, b);
    return;

deliver:
    tunnelPrevDownstreamPayload(t, l, b);
    if (! ts->connect && ls->body.kind == kHpsBodyDone)
        hpcClose(t, l);
    return;

close:
    lineReuseBuffer(l, b);
    if ((ls->accepted && ls->body.kind != kHpsBodyDone) || tunnelReceiverPayloadPending(t, l, true))
        tunnelFailLine(t, l);
    else
        hpcClose(t, l);
}
