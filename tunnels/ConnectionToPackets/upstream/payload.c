#include "structure.h"

#include "loggers/network_logger.h"

static atomic_log_rate_limiter_t ctp_admission_log;

input_result_t ctpTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    if (UNLIKELY(ctpLineIsPacketLine(t, l)))
    {
        LOGF("ConnectionToPackets: unexpected upstream Payload on the packet line");
        abortProgramNow(1);
    }

    ctp_tstate_t *ts = tunnelGetState(t);
    ctp_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(! ctpTunnelAccepting(t)))
    {
        // A final batch can arrive after this node stopped. Do not report
        // successful completion of a stream whose accepted bytes were lost.
        const bool required = ls->kind == kCtpLineKindTcp && inputLength(incoming) != 0;
        inputDrop(incoming);
        if (required)
            tunnelFailLine(t, l);
        return kInputReady;
    }

    if (ls->kind == (uint8_t) kCtpLineKindUdp)
    {
        ctpUdpSendPayload(t, l, ls, inputTake(incoming));
        return kInputReady;
    }

    if (UNLIKELY(inputLength(incoming) == 0))
    {
        inputDrop(incoming);
        return kInputReady;
    }

    // The explicit write gate admits only one delivery at a time. Check
    // this node's byte policy before giving lwIP any part of that delivery.
    const size_t incoming_bytes = inputLength(incoming);
    if (UNLIKELY(incoming_bytes > (uint64_t) ts->max_pending_bytes + ts->pending_delivery_headroom))
    {
        if (atomicLogRateLimiterShouldLog(&ctp_admission_log, kCtpDropLogIntervalMs))
        {
            LOGW("ConnectionToPackets: resetting TCP flow: max-pending-bytes admission refused "
                 "(incoming_bytes=%zu, max-pending-bytes=%u, delivery_headroom_bytes=%u)",
                 incoming_bytes,
                 (unsigned) ts->max_pending_bytes,
                 (unsigned) ts->pending_delivery_headroom);
        }
        tunnelFailLine(t, l);
        return kInputReady;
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
        return kInputReady;
    }

    if (UNLIKELY(flushed == kCtpFlushTerminal))
    {
        LOGD("ConnectionToPackets: lwIP refused this flow's payload for good, closing it");
        tunnelFailLine(t, l);
        return kInputReady;
    }

    // Publish pressure only after reconciling required local cleanup.
    ctpApplyWriteBackpressure(t, l);
    return kInputReady;
}
