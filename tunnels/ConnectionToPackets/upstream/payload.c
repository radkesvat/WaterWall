#include "structure.h"

#include "loggers/network_logger.h"

static atomic_log_rate_limiter_t ctp_admission_log;

/*
 * Why this runs before the queue takes the buffer: comparing the queue length
 * after insertion means the over-limit bytes are already owned, and the close
 * path that follows would hand them to the graceful closer. Refusing first keeps
 * the limit an admission decision rather than a delivery decision.
 *
 * Delivery headroom covers input already delivered before Pause can take
 * effect. The configured budget and entry limit remain bounded admission rules.
 *
 * Returns the name of the limit that refused the payload, or NULL to admit it.
 */
static const char *ctpRefusePendingPayload(const ctp_tstate_t *ts, ctp_lstate_t *ls, uint32_t len)
{
    const size_t   queued  = bufferqueueGetLength(&ls->pending_queue);
    const size_t   entries = bufferqueueGetEntryCount(&ls->pending_queue);
    const uint64_t maximum = (uint64_t) ts->max_pending_bytes + ts->pending_delivery_headroom;

    if (UNLIKELY(queued > maximum || (size_t) len > maximum - queued))
    {
        return "max-pending-bytes";
    }

    if (UNLIKELY(entries >= (size_t) kCtpMaxPendingEntries))
    {
        return "retained-entry limit";
    }

    return NULL;
}

void ctpTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (UNLIKELY(ctpLineIsPacketLine(t, l)))
    {
        LOGF("ConnectionToPackets: unexpected upstream Payload on the packet line");
        abortProgramNow(1);
        return;
    }

    ctp_tstate_t *ts = tunnelGetState(t);
    ctp_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ctpTunnelIsStopping(t)))
    {
        // A final batch can arrive after this node stopped. Do not report
        // successful completion of a stream whose accepted bytes were lost.
        const bool required = ls->kind == kCtpLineKindTcp && sbufGetLength(buf) != 0;
        lineReuseBuffer(l, buf);
        if (required)
            tunnelFailLine(t, l);
        return;
    }

    if (ls->kind == (uint8_t) kCtpLineKindUdp)
    {
        ctpUdpSendPayload(t, l, ls, buf);
        return;
    }

    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    const size_t incoming_bytes = sbufGetLength(buf);
    const char  *refusal        = ctpRefusePendingPayload(ts, ls, incoming_bytes);

    if (UNLIKELY(refusal != NULL))
    {
        // The configured budget plus one delivery allowance is exhausted.
        // Refuse further input without passing it to the graceful closer.
        lineReuseBuffer(l, buf);
        if (atomicLogRateLimiterShouldLog(&ctp_admission_log, kCtpDropLogIntervalMs))
        {
            LOGW("ConnectionToPackets: resetting TCP flow: %s admission refused "
                 "(queued_bytes=%zu, incoming_bytes=%zu, max-pending-bytes=%u, delivery_headroom_bytes=%u, "
                 "queued_entries=%zu, entry_limit=%u)",
                 refusal,
                 bufferqueueGetLength(&ls->pending_queue),
                 incoming_bytes,
                 (unsigned) ts->max_pending_bytes,
                 (unsigned) ts->pending_delivery_headroom,
                 bufferqueueGetEntryCount(&ls->pending_queue),
                 (unsigned) kCtpMaxPendingEntries);
        }
        tunnelFailLine(t, l);
        return;
    }

    /*
     * Everything goes through the queue, including bytes that could be written
     * immediately. That is what keeps ordering trivially correct across the
     * pre-connect window, a full send window and a partial tcp_write().
     */
    if (UNLIKELY(! bufferqueueTryPushBack(&ls->pending_queue, &buf)))
    {
        // Queue size or storage charge is unrepresentable. Reset only that flow.
        lineReuseBuffer(l, buf);
        if (atomicLogRateLimiterShouldLog(&ctp_admission_log, kCtpDropLogIntervalMs))
        {
            LOGW("ConnectionToPackets: resetting TCP flow: pending queue geometry refused "
                 "(queued_bytes=%zu, incoming_bytes=%zu, queued_entries=%zu)",
                 bufferqueueGetLength(&ls->pending_queue),
                 incoming_bytes,
                 bufferqueueGetEntryCount(&ls->pending_queue));
        }
        tunnelFailLine(t, l);
        return;
    }

    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard                  entered;
    const ctp_flush_result_t flushed = ctpFlushPendingLocked(ls);
    wwLwipEngineLeave(ls->engine, previous);
    // A refused engine callback can enqueue this slot for local cleanup.
    // Reconciliation consumes that exact marker and can clear the slot.
    const bool terminal = ls->terminal_pending;
    ctpDrainTerminalLinesOnCurrentWorker(t, lineGetWID(l));
    if (terminal)
    {
        return;
    }

    if (UNLIKELY(flushed == kCtpFlushTerminal))
    {
        LOGD("ConnectionToPackets: lwIP refused this flow's payload for good, closing it");
        tunnelFailLine(t, l);
        return;
    }

    // Publish pressure only after reconciling required local cleanup.
    ctpApplyWriteBackpressure(t, l);
}
