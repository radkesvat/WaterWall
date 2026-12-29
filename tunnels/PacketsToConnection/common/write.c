#include "structure.h"

#include "loggers/network_logger.h"
#include "lwip/bridge_write.h"

void ptcAckQueuePushBack(ptc_lstate_t *ls, uint32_t total)
{
    // Bounded by max_pending_entries. Reserve before the first COPY.
    const bool reserved = sbuf_ack_queue_t_reserve(&ls->ack_queue, sbuf_ack_queue_t_size(&ls->ack_queue) + 1);
    assert(reserved);
    discard     reserved;
    sbuf_ack_t *record = sbuf_ack_queue_t_push_back(&ls->ack_queue, ((sbuf_ack_t) {.total = total}));

    if (UNLIKELY(record == NULL))
    {
        LOGF("PacketsToConnection: acknowledgement record insertion failed after a successful reservation");
        abortProgramNow(1);
    }

    /*
     * The caller admitted these bytes against the limit before handing over
     * ownership, so the sum cannot pass a `uint32_t` here.
     */
    assert(ls->pending_bytes <= UINT32_MAX - total);
    ls->pending_bytes += total;
}

void ptcAckQueuePopFront(ptc_lstate_t *ls)
{
    const sbuf_ack_t *ack = sbuf_ack_queue_t_front(&ls->ack_queue);

    /* A record owns a charged payload total. Underflow means ownership or
     * accounting corruption, so Release must not silently enlarge admission. */
    if (UNLIKELY(ls->pending_bytes < ack->total))
    {
        LOGF("PacketsToConnection: acknowledgement total exceeds pending byte charge");
        abortProgramNow(1);
    }
    ls->pending_bytes -= ack->total;
    sbuf_ack_queue_t_pop_front(&ls->ack_queue);
}

bool ptcPendingBytesWouldOverflow(const ptc_tstate_t *ts, const ptc_lstate_t *ls, uint32_t len)
{
    // The current payload can cross the limit before the input gate closes.
    const uint64_t maximum = (uint64_t) ts->max_pending_bytes + ts->pending_delivery_headroom;
    return ls->pending_bytes > maximum || len > maximum - ls->pending_bytes;
}

bool ptcPendingEntriesExhausted(const ptc_tstate_t *ts, const ptc_lstate_t *ls)
{
    // One-byte deliveries each require their own ACK record.
    return (size_t) sbuf_ack_queue_t_size(&ls->ack_queue) >= (size_t) ts->max_pending_entries;
}

ptc_flush_result_t ptcFlushWriteInput(ptc_lstate_t *ls)
{
    struct tcp_pcb *tpcb = ls->tcp_pcb;
    if (tpcb == NULL)
        return kPtcFlushTerminal;

    stream_input_t *stream = inputStream(tunnelInput(ls->tunnel, ls->line, false));
    assert(stream);
    streamDiscardEmpty(stream);
    if (streamAvailable(stream))
    {
        // The hold keeps all subsequent deliveries in dispatch. Only the
        // newest ACK record can refer to an unsubmitted suffix.
        sbuf_ack_t *ack = sbuf_ack_queue_t_back_mut(&ls->ack_queue);
        assert(streamAvailable(stream) == ack->total - ack->submitted);
        const err_t written = wwLwipBridgeWriteInput(tpcb, stream);
        if (written != ERR_MEM && written != ERR_OK)
        {
            tcp_poll(tpcb, NULL, 0);
            ls->write_poll_armed = false;
            return kPtcFlushTerminal;
        }
        ack->submitted = ack->total - (uint32_t) streamAvailable(stream);
    }

    const ptc_tstate_t *state = tunnelGetState(ls->tunnel);
    if (! streamAvailable(stream) && ls->pending_bytes <= state->max_pending_bytes &&
        ! ptcPendingEntriesExhausted(state, ls))
    {
        ls->write_paused = false;
        if (ls->write_poll_armed)
        {
            tcp_poll(tpcb, NULL, 0);
            ls->write_poll_armed = false;
        }
        return kPtcFlushComplete;
    }

    // A fully copied write may still have a large charged ACK record. Keep
    // production paused until the configured budget can admit the next delivery.
    ls->write_paused = true;
    if (! ls->write_poll_armed)
    {
        tcp_poll(tpcb, ptcTcpPollCallback, kPtcWritePollInterval);
        ls->write_poll_armed = true;
    }
    return kPtcFlushRetryable;
}

static err_t ptcQueueWriteRetryLocked(ptc_lstate_t *ls, struct tcp_pcb *tpcb)
{
    if (ls->receive_credit.retry_write != NULL)
    {
        wwLwipBridgeWakeWriter(&ls->receive_credit, ls->tunnel, ls->line);
        return ERR_OK;
    }
    if (ls->write_retry_queued || ! tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
    {
        return ERR_OK;
    }

    ls->write_retry_queued                        = true;
    const line_task_submit_result_e submit_result = lineScheduleTask(ls->line, ptcWriteRetryTask, ls->tunnel, NULL);
    if (submit_result == kLineTaskSubmitRejectedSettled)
    {
        ls->write_retry_queued = false;
        tcp_poll(tpcb, NULL, 0);
        ls->write_poll_armed = false;
        if (ptcRequiredControlRefusedLocked(ls, "TCP write retry"))
        {
            return ERR_ABRT;
        }
    }
    else
    {
        assert(submit_result == kLineTaskSubmitAcceptedAsync);
    }
    return ERR_OK;
}

err_t ptcTcpSendCompleteCallback(void *arg, struct tcp_pcb *tpcb, u16_t len)
{
    ptc_lstate_t *ls = arg;

    if (ls == NULL || ls->kind != kPtcLineKindTcp || ls->tcp_pcb != tpcb)
    {
        return ERR_OK;
    }

    assert(currentThreadOwnsWorker(lineGetWID(ls->line)));
    assert(wwLwipEngineCurrent() == ls->engine);

    while (len > 0 && ! sbuf_ack_queue_t_is_empty(&ls->ack_queue))
    {
        sbuf_ack_t *ack = sbuf_ack_queue_t_front_mut(&ls->ack_queue);

        /* Every active record has unacknowledged bytes. Invalid progress
         * would strand its ownership and invalidate the pending-byte budget. */
        if (UNLIKELY(ack->written >= ack->total))
        {
            LOGF("PacketsToConnection: invalid acknowledgement record progress");
            abortProgramNow(1);
        }

        const uint32_t remaining = ack->total - ack->written;
        const uint16_t cost      = (uint16_t) min(remaining, (uint32_t) len);

        if (UNLIKELY(ack->submitted > ack->total || ack->written + cost > ack->submitted))
        {
            LOGF("PacketsToConnection: acknowledgement exceeds bytes submitted to lwIP");
            abortProgramNow(1);
        }
        ack->written += cost;
        len -= cost;

        if (ack->written == ack->total)
            ptcAckQueuePopFront(ls);
    }

    // Credit is settled in the stack. Leave it before borrowing WW
    // input, even when an ACK frees the entire pending suffix.
    if (ls->write_paused && tunnelDispatchHasTime(ls->line))
        return ptcQueueWriteRetryLocked(ls, tpcb);
    return ERR_OK;
}

err_t ptcTcpPollCallback(void *arg, struct tcp_pcb *tpcb)
{
    ptc_lstate_t *ls = arg;

    if (ls == NULL || ls->tcp_pcb != tpcb || ls->kind != kPtcLineKindTcp)
    {
        return ERR_OK;
    }
    return ptcQueueWriteRetryLocked(ls, tpcb);
}

void ptcWriteRetryTask(tunnel_t *t, line_t *l)
{
    ptc_lstate_t *ls       = lineGetState(l, t);
    ls->write_retry_queued = false;
    ptcRetryWriter(ls);
}

void ptcRetryWriter(void *userdata)
{
    ptc_lstate_t *ls = userdata;
    tunnel_t     *t  = ls->tunnel;
    line_t       *l  = ls->line;
    if (ls->tcp_pcb == NULL)
        return;

    ww_lwip_engine_t *previous;
    const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
    assert(entered);
    discard                  entered;
    const ptc_flush_result_t result = ptcFlushWriteInput(ls);
    if (result == kPtcFlushTerminal)
    {
        struct tcp_pcb *pcb = ls->tcp_pcb;
        ptcDetachTcpPcbLocked(ls);
        tcp_abort(pcb);
    }
    wwLwipEngineLeave(ls->engine, previous);

    if (result == kPtcFlushTerminal)
    {
        tunnelFailLine(t, l);
        return;
    }
    if (result == kPtcFlushComplete)
    {
        ptcReleaseDownstreamInput(t, l);
    }
}
