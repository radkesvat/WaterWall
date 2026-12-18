#include "internal.h"

#include "loggers/network_logger.h"

static sbuf_t *receiveHead(vmessserver_lstate_t *ls)
{
    if (ls->input_head == NULL)
        ls->input_head = bufferqueuePopFrontReserved(&ls->pending_up, &ls->input_reservation);
    return ls->input_head;
}

static void recycleEmptyHead(vmessserver_lstate_t *ls)
{
    if (ls->input_head != NULL && sbufGetLength(ls->input_head) == 0)
    {
        bufferbudgetReservationRelease(&ls->input_reservation);
        lineReuseBuffer(ls->line, ls->input_head);
        ls->input_head = NULL;
    }
}

bool vmessserverGatherHeader(vmessserver_lstate_t *ls, uint16_t needed)
{
    assert(needed <= sizeof(ls->header));
    while (ls->header_filled < needed)
    {
        sbuf_t *head = receiveHead(ls);
        if (head == NULL)
            return false;
        uint32_t count = (uint32_t) MIN_SIZE(needed - ls->header_filled, sbufGetLength(head));
        sbufReadRangeToMemory(head, ls->header + ls->header_filled, count);
        bufferbudgetReservationSetBytes(&ls->input_reservation, sbufGetLength(head));
        ls->header_filled += count;
        recycleEmptyHead(ls);
    }
    return true;
}

void vmessserverRetainActiveHead(vmessserver_lstate_t *ls)
{
    if (ls->input_head != NULL)
    {
        bool restored = bufferqueueTryPushFrontReserved(&ls->pending_up, &ls->input_head, &ls->input_reservation);
        if (! restored)
        {
            LOGF("VmessServer: failed to restore the reserved active input head");
            abortProgramNow(1);
        }
        ls->input_head = NULL;
    }
}

static bool deliverDecoded(tunnel_t *t, line_t *line, vmessserver_lstate_t *ls, sbuf_t *payload, line_t **selected)
{
    if (ls->request.command == kVmessCmdUdp)
        return vmessserverDeliverUdp(t, line, ls, payload, selected);

    line_t *service = ls->tcp_service_line;
    assert(service != NULL);
    *selected                = service;
    vmessserver_tstate_t *ts = tunnelGetState(t);
    atomicAddU64(&ts->stats.rx_application_bytes, sbufGetLength(payload));
    tunnelNextUpStreamPayload(t, service, payload);
    return true;
}

/* Yield between batches of TCP or UDP records. Leave the suffix in the
 * parser with its original reservation and resume independently of Pause. */
static size_t pendingDeliveries(tunnel_t *t, const vmessserver_lstate_t *ls)
{
    if (ls->tcp_service_line)
        return linePendingDispatchCount(ls->tcp_service_line);
    if (ls->udp_remote_line)
        return linePendingDispatchCount(ls->udp_remote_line);

    /* A new carrier buffer can arrive before any handoff from the
     * previous one ran. All packetaddr destinations share this burst. */
    size_t pending = 0;
    if (ls->udp_destinations)
    {
        const vmessserver_tstate_t *ts = tunnelGetState(t);
        for (size_t i = 0; i < ts->packetaddr_max_destinations && pending < kVmessServerBurst; ++i)
            if (ls->udp_destinations[i])
                pending += linePendingDispatchCount(ls->udp_destinations[i]);
    }
    return pending;
}

static void continueInput(void *userdata)
{
    vmessserver_lstate_t *ls   = userdata;
    tunnel_t             *t    = ls->tunnel;
    line_t               *line = ls->line;
    if (! lineCanStartWork(line, t) || ls->next_finished)
        return;
    if (! tunnelDispatchCanStartBatch(line) || pendingDeliveries(t, ls) != 0)
    {
        if (! wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
            vmessserverCloseLineBidirectional(t, line);
        return;
    }
    vmessserverProcessInput(t, line);
}

static bool drainRecords(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls)
{
    const vmess_record_input_t input = {
        .pending = &ls->pending_up, .head = &ls->input_head, .reservation = &ls->input_reservation};
    const bool independent = tunnelDispatchCanStartBatch(l);
    line_t    *selected    = NULL;
    size_t used = pendingDeliveries(t, ls);
    while (ls->input_bytes != 0)
    {
        /* A direct handoff can retire its receiver while reverse Finish
         * still waits. Preserve the unread records for a replacement
         * backend, or let wire/service loss cancel the reader. */
        if (used >= kVmessServerBurst ||
            (independent && (tunnelDispatchHasFeedback(l) || (selected && tunnelDispatchHasFeedback(selected)))))
        {
            if (wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
                return true;
            vmessserverReason(ls, kVmessServerReasonAdmission);
            goto close;
        }
        ++used;
        if (ls->input_crypto.raw)
        {
            sbuf_t *out = receiveHead(ls);
            if (! out)
                return true;
            ls->input_head = NULL;
            ls->input_bytes -= sbufGetLength(out);
            bufferbudgetReservationRelease(&ls->input_reservation);
            if (! deliverDecoded(t, l, ls, out, &selected))
                return false;
            continue;
        }
        vmess_record_result_t result = vmessRecordReaderRead(&ls->record_reader, &ls->input_crypto, &input);
        assert(result.consumed <= ls->input_bytes);
        ls->input_bytes -= result.consumed;
        switch (result.status)
        {
        case kVmessRecordNeedMore:
            return true;
        case kVmessRecordLengthError:
            vmessserverReason(ls, kVmessServerReasonLengthAuth);
            goto close;
        case kVmessRecordBodyError:
            vmessserverReason(ls, kVmessServerReasonBodyAuth);
            goto close;
        case kVmessRecordLimitError:
            vmessserverReason(ls, kVmessServerReasonAdmission);
            goto close;
        case kVmessRecordPayload:
        case kVmessRecordEof:
            break;
        }
        vmessserver_tstate_t *ts = tunnelGetState(t);
        atomicAddU64(&ts->stats.rx_records, 1);
        if (ls->input_crypto.security != VMESS_SECURITY_NONE && ls->input_crypto.counter == 0)
            atomicAddU64(&ts->stats.wrap_events, 1);
        if (result.status == kVmessRecordEof)
        {
            vmessserverReason(ls, kVmessServerReasonNormal);
            goto close;
        }
        sbuf_t *out = result.payload;
        if (! deliverDecoded(t, l, ls, out, &selected))
            return false;
        if (ls->input_crypto.counter_policy == kVmessCounterStrict &&
            ls->input_crypto.security != VMESS_SECURITY_NONE && ls->input_crypto.counter > UINT16_MAX)
        {
            vmessserverReason(ls, kVmessServerReasonStrictExhaustion);
            atomicAddU64(&ts->stats.strict_exhaustion, 1);
            goto close;
        }
    }
    return true;
close:
    vmessserverCloseLineBidirectional(t, l);
    return false;
}

/* A flow frame, authentication callback or parser wake owns one input
 * pass. Backend replies cannot reenter the wire in any of these contexts. */
void vmessserverProcessInput(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVmessServerPhaseClosing || ls->next_finished || wloopDeferPending(&ls->input_wake) ||
        tunnelFeedbackPending(&ls->branch_feedback))
        return;
    if (ls->phase == kVmessServerPhaseWaitInitial && ! vmessserverHandleInitialRequest(t, l, ls))
        return;
    if (ls->crypto_ready)
        discard drainRecords(t, l, ls);
}
