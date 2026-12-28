#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

static bool deliverDecoded(tunnel_t *t, line_t *line, vmessserver_lstate_t *ls, sbuf_t *payload, line_t **selected)
{
    if (ls->request.command == kVmessCmdUdp)
        return vmessserverDeliverUdp(t, line, ls, payload, selected);

    line_t *service = ls->tcp_service_line;
    assert(service != NULL);
    *selected                = service;
    vmessserver_tstate_t *ts = tunnelGetState(t);
    atomicAddU64(&ts->stats.rx_application_bytes, sbufGetLength(payload));
    if (tunnelSubmitPayload(t, service, true, payload, NULL, NULL) == kTunnelPayloadRefused)
    {
        tunnelFailLine(t, line);
        return false;
    }
    return true;
}

/* The shared UDP burst includes already submitted records on every
 * destination. A resumed parser also waits for earlier assignment results. */
static size_t pendingDeliveries(tunnel_t *t, const vmessserver_lstate_t *ls, line_t **waiting)
{
    /* A new carrier buffer can arrive before any handoff from the
     * previous one ran. All packetaddr destinations share this burst. */
    const vmessserver_tstate_t *ts      = tunnelGetState(t);
    const size_t                count   = ls->udp_destinations ? ts->packetaddr_max_destinations : 1;
    size_t pending = 0;
    for (size_t i = 0; i < count && pending < kVmessServerBurst; ++i)
    {
        line_t *target = ls->udp_destinations ? ls->udp_destinations[i]
                                              : (ls->tcp_service_line ? ls->tcp_service_line : ls->udp_remote_line);
        if (! target)
            continue;
        /* A direct UDP handoff can retire this exact backend. Let an
         * assigned batch reach it before decoding records for a replacement. */
        if (waiting && (ls->tcp_service_line ? tunnelPayloadBatchShouldYield(target, true, kVmessServerBurst)
                                             : tunnelPayloadPending(target, true)))
        {
            *waiting = target;
            break;
        }
        if (tunnelPayloadShouldYield(target, true))
            return kVmessServerBurst;
        pending += lineQueuedPayloadCount(target, true);
    }
    return pending;
}

typedef enum
{
    kWireIdle,
    kWireBlocked,
    kWireClosed
} wire_result_t;

static wire_result_t waitForTarget(vmessserver_lstate_t *ls, line_t *target, bool capacity)
{
    tunnel_t *t            = ls->tunnel;
    ls->waiting_for_remote = target;
    if (! tunnelDispatchAdmitCallback(target, t))
        return kWireBlocked; // The member's cleanup wakes a surviving carrier.
    const bool armed = capacity ? tunnelNotifyCapacity(t, target, true, false, kVmessServerBurst)
                                : tunnelNotifyDelivery(t, target, true, false);
    if (! armed)
    {
        tunnelFailLine(t, ls->line);
        return kWireClosed;
    }
    return kWireBlocked;
}

static wire_result_t drainRecords(vmessserver_lstate_t *ls, input_t *input, bool resumed)
{
    tunnel_t       *t         = ls->tunnel;
    line_t         *l         = ls->line;
    stream_input_t *stream    = inputStream(input);
    const size_t    initial   = streamAvailable(stream);
    const bool      finishing = tunnelFinishIsDeferred(t, l);
    size_t          used      = 0;
    line_t         *selected  = NULL;
    /* A prepared zero-body EOF can resume with no bytes on the cursor. */
    while (streamAvailable(stream) || ls->input_crypto.pending)
    {
        if (! ls->input_crypto.raw)
        {
            const vmess_record_status_t status = vmessRecordPrepare(&ls->input_crypto, stream);
            if (status == kVmessRecordNeedMore)
                return kWireIdle;
            if (status != kVmessRecordReady)
            {
                vmessserverReason(
                    ls, status == kVmessRecordLengthError ? kVmessServerReasonLengthAuth : kVmessServerReasonAdmission);
                goto failed;
            }
        }
        if (! used)
        {
            /* Only a complete record needs the destination. A closing TCP
             * service must settle its earlier writes before the next pass. */
            line_t *service = ls->tcp_service_line;
            if (finishing && service && tunnelDeliveryPending(service, true))
                return waitForTarget(ls, service, false);
            line_t *waiting = NULL;
            used            = pendingDeliveries(t, ls, resumed ? &waiting : NULL);
            if (waiting)
                return waitForTarget(ls, waiting, service && ! finishing);
        }
        /* Leave a native datagram unassigned while its destination's
         * earlier Finish and reply are waiting for delivery. */
        line_t *remote = ls->packetaddr ? selected : ls->udp_remote_line;
        if (remote && (! lineCanStartWork(remote, t) || ! tunnelCanSend(t, remote, true)))
        {
            ls->waiting_for_remote = remote;
            return kWireBlocked;
        }
        if (resumed && ! ls->tcp_service_line && selected && tunnelPayloadPending(selected, true))
            return waitForTarget(ls, selected, false);

        if (used >= kVmessServerBurst || initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes ||
            (selected && tunnelPayloadShouldYield(selected, true)))
        {
            if (finishing && ls->tcp_service_line)
                return waitForTarget(ls, ls->tcp_service_line, false);
            if (! tunnelRequestTurn(t, l, true, finishing))
                goto failed;
            return kWireBlocked;
        }
        if (ls->tcp_service_line &&
            (! lineCanStartWork(ls->tcp_service_line, t) || ! tunnelCanSend(t, ls->tcp_service_line, true)))
        {
            if (finishing)
                goto failed;
            ls->waiting_for_remote = ls->tcp_service_line;
            return kWireBlocked;
        }
        ++used;
        if (ls->input_crypto.raw)
        {
            const size_t amount = min(inputLength(input), (size_t) kTunnelPayloadHandoffBytes);
            sbuf_t      *out    = streamTakeBytes(stream, amount);
            if (! out || ! deliverDecoded(t, l, ls, out, &selected))
                return kWireClosed;
            continue;
        }
        vmess_record_result_t result = vmessRecordTake(&ls->input_crypto, stream, lineGetBufferPool(l));
        if (result.status == kVmessRecordBodyError || result.status == kVmessRecordLimitError)
        {
            vmessserverReason(
                ls, result.status == kVmessRecordBodyError ? kVmessServerReasonBodyAuth : kVmessServerReasonAdmission);
            goto failed;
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
            return kWireClosed;
        if (ls->input_crypto.counter_policy == kVmessCounterStrict &&
            ls->input_crypto.security != VMESS_SECURITY_NONE && ls->input_crypto.counter > UINT16_MAX)
        {
            vmessserverReason(ls, kVmessServerReasonStrictExhaustion);
            atomicAddU64(&ts->stats.strict_exhaustion, 1);
            goto close;
        }
    }
    return kWireIdle;
failed:
    if (ls->tcp_service_line || finishing)
    {
        tunnelFailLine(t, l);
        return kWireClosed;
    }
close:
    if (finishing)
        tunnelCompleteFinish(t, l);
    else
        tunnelCloseFrom(t, l);
    return kWireClosed;
}

/* Auth callbacks run on a timer. Their protected continuation can begin
 * draining before a fresh Payload arrives. Count such work in drainable
 * storage only while an independent wake is armed. */
static wire_result_t process(vmessserver_lstate_t *ls, input_t *input, bool resumed)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    if (ls->phase == kVmessServerPhaseWaitInitial)
    {
        if (! vmessserverHandleInitialRequest(t, l, ls, inputStream(input)))
            return kWireClosed;
        if (! ls->crypto_ready)
            return kWireIdle;
    }
    return drainRecords(ls, input, resumed);
}

input_result_t vmessserverProcessInput(tunnel_t *t, line_t *l, input_t *input)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);
    if (inputIsRetry(input))
        tunnelSetInputDrainable(t, l, true, false);
    return process(ls, input, inputIsRetry(input)) == kWireBlocked ? kInputBlocked : kInputReady;
}

void vmessserverResumeInput(vmessserver_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    if (ls->waiting_for_remote || ls->next_finished)
        return;
    if (! tunnelFinishIsDeferred(t, l))
    {
        if (tunnelInputAwaitingResume(t, l, true))
        {
            tunnelResumeInput(t, l, true);
            return;
        }
        tunnelSetInputDrainable(t, l, true, false);
        if (process(ls, tunnelInput(t, l, true), true) == kWireBlocked)
            tunnelSetInputDrainable(t, l, true, true);
        return;
    }

    /* A closing service must accept earlier writes before the next
     * bounded pass. UDP can still replace a detached destination. */
    if (ls->tcp_service_line)
    {
        line_t *service = ls->tcp_service_line;
        if (! lineCanStartWork(service, t) || ! tunnelCanSend(t, service, true))
        {
            tunnelFailLine(t, l);
            return;
        }
    }
    input_t *input = tunnelInput(t, l, true);
    if (drainRecords(ls, input, true) != kWireIdle)
        return;
    if (inputHasItem(input) || ls->input_crypto.pending)
        tunnelFailLine(t, l);
    else
        tunnelCompleteFinish(t, l);
}

void vmessserverFinishInput(vmessserver_lstate_t *ls)
{
    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    if (! tunnelInputHasItem(t, l, true) && ! ls->input_crypto.pending)
        return;
    if (! ls->crypto_ready)
    {
        tunnelFailLine(t, l);
        return;
    }
    if (ls->waiting_for_remote)
    {
        tunnelCancelNotify(t, ls->waiting_for_remote, true, kNotifyCapacity | kNotifyDelivery);
        ls->waiting_for_remote = NULL;
    }
    tunnelCancelNotify(t, l, false, kNotifyGateOpen);
    tunnelCancelDownstreamRetry(t, l);
    tunnelDeferFinish(t, l);
    vmessserverResumeInput(ls);
}
