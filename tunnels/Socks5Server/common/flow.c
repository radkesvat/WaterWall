#include "internal.h"

#include "loggers/network_logger.h"

bool socks5serverQueueControl(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream)
{
    socks5server_lstate_t *ls    = lineGetState(l, t);
    buffer_queue_t        *queue = upstream ? &ls->pending_up : &ls->pending_down;

    const size_t active_bytes    = upstream ? bufferstreamGetLength(&ls->in_stream) : 0;
    const size_t active_charge   = upstream ? bufferstreamGetCharge(&ls->in_stream) : 0;
    const size_t queued_bytes    = bufferqueueGetLength(queue);
    const size_t queued_charge   = bufferqueueGetCharge(queue);
    const size_t incoming_bytes  = sbufGetLength(buf);
    const size_t incoming_charge = sbufGetQueueCharge(buf);

    const bool bytes_full =
        socks5ExceedsPendingLimit(kSocks5ServerMaxPendingBytes, active_bytes, queued_bytes, incoming_bytes);
    const bool charge_full =
        socks5ExceedsPendingLimit(kSocks5ServerMaxPendingCharge, active_charge, queued_charge, incoming_charge);
    if (! bytes_full && ! charge_full && bufferqueueTryPushBack(queue, &buf))
        return true;

    LOGW("Socks5Server: closing connection: %s pending data %s "
         "(parser_bytes=%zu, queued_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u, parser_charge_bytes=%zu, "
         "queued_charge_bytes=%zu, incoming_charge_bytes=%zu, limit_charge_bytes=%u)",
         upstream ? "upstream" : "downstream",
         bytes_full    ? "byte limit exceeded"
         : charge_full ? "storage charge limit exceeded"
                       : "queue admission failed",
         active_bytes,
         queued_bytes,
         incoming_bytes,
         (unsigned) kSocks5ServerMaxPendingBytes,
         active_charge,
         queued_charge,
         incoming_charge,
         (unsigned) kSocks5ServerMaxPendingCharge);
    lineReuseBuffer(l, buf);
    socks5serverCloseControlLineBidirectional(t, l);
    return false;
}

static bool hasReadyUpstreamInput(const socks5server_lstate_t *ls)
{
    return ! ls->input_draining &&
           (! bufferstreamIsEmpty(&ls->in_stream) || bufferqueueGetEntryCount(&ls->pending_up) != 0);
}

bool socks5serverDrainControl(tunnel_t *t, line_t *l)
{
    assert(socks5serverHasControlState(t, l));
    socks5server_lstate_t *ls = lineGetState(l, t);
    if (ls->control_draining || ls->next_initializing)
        return true;
    ls->control_draining = true;
    if (ls->phase == kSocks5ServerPhaseConnectStarting)
    {
        assert(ls->next_initialized && ! ls->connect_reply_sent);
        sbuf_t *reply          = socks5serverCreateCommandReply(l, kSocks5ReplySucceeded, NULL);
        ls->phase              = kSocks5ServerPhaseTcpEstablished;
        ls->connect_reply_sent = true;
        if (UNLIKELY(! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, reply)) ||
            ! socks5serverHasControlState(t, l))
            return false;
    }
    // Either direction can admit work for the other while this drain owns ordering.
    do
    {
        // The original request tail precedes input nested in Init or the reply callback.
        while (hasReadyUpstreamInput(ls))
        {
            sbuf_t *buf = ! bufferstreamIsEmpty(&ls->in_stream) ? bufferstreamTakeChunk(&ls->in_stream)
                                                                : bufferqueuePopFront(&ls->pending_up);
            if (UNLIKELY(! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf)) ||
                ! socks5serverHasControlState(t, l))
                return false;
        }
        while (ls->connect_reply_sent && bufferqueueGetEntryCount(&ls->pending_down))
        {
            sbuf_t *buf = bufferqueuePopFront(&ls->pending_down);
            if (UNLIKELY(! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, buf)) ||
                ! socks5serverHasControlState(t, l))
                return false;
        }
    } while (hasReadyUpstreamInput(ls));
    ls->control_draining = false;
    if (ls->phase == kSocks5ServerPhaseTcpEstablished && ! ls->input_draining && ! ls->pending_read_pause)
    {
        assert(ls->next_initialized && ls->connect_reply_sent);
        assert(bufferstreamIsEmpty(&ls->in_stream) && bufferqueueGetEntryCount(&ls->pending_up) == 0 &&
               bufferqueueGetEntryCount(&ls->pending_down) == 0);
        socks5serverLinestateDestroy(ls);
        tunnelBypassLine(t, l);
    }
    return true;
}
