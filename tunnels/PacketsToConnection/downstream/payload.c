#include "structure.h"

#include "loggers/network_logger.h"

enum
{
    kPtcUdpMaxPayloadLen       = UINT16_MAX - IP_HLEN - UDP_HLEN,
    kPtcUdpDropLogIntervalMs   = 5U * 1000U,
    kPtcOverLimitLogIntervalMs = 5U * 1000U
};

static atomic_log_rate_limiter_t udp_oversize_log;
static atomic_log_rate_limiter_t udp_send_error_log;
static atomic_log_rate_limiter_t tcp_over_limit_log;

/* Requires the current owner engine. A UDP send retains no pending writes. */
static void ptcUdpSendLocked(ptc_lstate_t *ls, sbuf_t *buf, uint32_t buf_len)
{
    if (ls->udp_pcb == NULL)
    {
        return;
    }

    /* The size guard in the caller makes this narrowing explicit and lossless. */
    const u16_t  udp_len = (u16_t) buf_len;
    struct pbuf *p       = pbufAlloc(PBUF_TRANSPORT, udp_len, PBUF_POOL);

    if (p == NULL || pbuf_take(p, sbufGetMutablePtr(buf), udp_len) != ERR_OK)
    {
        if (p != NULL)
        {
            pbuf_free(p);
        }
        return;
    }

    const err_t err = udp_sendfrom(ls->udp_pcb, p, &ls->udp_local_addr, ls->udp_local_port);
    if (UNLIKELY(err != ERR_OK) && atomicLogRateLimiterShouldLog(&udp_send_error_log, kPtcUdpDropLogIntervalMs))
    {
        LOGW("PacketsToConnection: dropping UDP payload: lwIP send refused (error=%d, payload_bytes=%u)",
             (int) err,
             buf_len);
    }
    pbuf_free(p);
}

static void ptcWriteDatagram(tunnel_t *t, line_t *l, ptc_lstate_t *ls, input_t *input, uint32_t length)
{
    if (UNLIKELY(length > kPtcUdpMaxPayloadLen))
    {
        if (atomicLogRateLimiterShouldLog(&udp_oversize_log, kPtcUdpDropLogIntervalMs))
        {
            LOGW("PacketsToConnection: dropping an oversized UDP payload (%u bytes, maximum %u)",
                 (unsigned int) length,
                 (unsigned int) kPtcUdpMaxPayloadLen);
        }
        inputDrop(input);
        return;
    }
    if (! ptcArmUdpIdleOnOwnerThread(ls))
    {
        inputDrop(input);
        tunnelCloseFrom(t, l);
        return;
    }

    sbuf_t           *buf = inputTake(input);
    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard entered;
    ptcUdpSendLocked(ls, buf, length);
    wwLwipEngineLeave(ls->engine, previous);
    lineReuseBuffer(l, buf);
}

input_result_t ptcTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    ptc_tstate_t *ts = tunnelGetState(t);
    ptc_lstate_t *ls = lineGetState(l, t);
    const uint32_t buf_len = (uint32_t) inputLength(input);

    if (ls->kind == kPtcLineKindUdp)
    {
        ptcWriteDatagram(t, l, ls, input, buf_len);
        return kInputReady;
    }

    if (UNLIKELY(! buf_len || ls->tcp_pcb == NULL))
    {
        inputDrop(input);
        if (buf_len)
            tunnelFailLine(t, l);
        return kInputReady;
    }

    if (UNLIKELY(ptcPendingBytesWouldOverflow(ts, ls, buf_len) || ptcPendingEntriesExhausted(ts, ls)))
    {
        if (atomicLogRateLimiterShouldLog(&tcp_over_limit_log, kPtcOverLimitLogIntervalMs))
        {
            LOGW("PacketsToConnection: closing TCP flow: retained payload admission refused "
                 "(pending_bytes=%u, incoming_bytes=%u, max-pending-bytes=%u, delivery_headroom_bytes=%u, "
                 "pending_entries=%zu, entry_limit=%u)",
                 (unsigned) ls->pending_bytes,
                 buf_len,
                 (unsigned) ts->max_pending_bytes,
                 (unsigned) ts->pending_delivery_headroom,
                 sbuf_ack_queue_t_size(&ls->ack_queue),
                 (unsigned) ts->max_pending_entries);
        }
        tunnelFailLine(t, l);
        return kInputReady;
    }

    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard entered;
    ptcAckQueuePushBack(ls, buf_len);
    const ptc_flush_result_t outcome = ptcFlushWriteInput(ls);
    if (outcome == kPtcFlushTerminal)
    {
        struct tcp_pcb *pcb = ls->tcp_pcb;
        ptcDetachTcpPcbLocked(ls);
        tcp_abort(pcb);
    }
    wwLwipEngineLeave(ls->engine, previous);

    if (outcome == kPtcFlushTerminal)
    {
        tunnelFailLine(t, l);
        return kInputReady;
    }

    if (outcome == kPtcFlushRetryable)
    {
        if (! ptcNextGateEnter(t))
        {
            ptcCloseLineForStop(t, l);
            return kInputReady;
        }
        tunnelSetInputDrainable(t, l, false, true);
        tunnelHoldDownstreamInput(t, l);
        ptcNextGateLeave(t);
    }
    return kInputReady;
}
