#include "internal.h"

static void sendDueRequest(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kVmessClientPhaseClosed && ! ls->request_sent && firstPayloadWindowIsDue(&ls->first_payload) &&
        ! ls->carrier_paused)
        vmessclientTransmit(t, l, NULL);
}

static void sendIdleHeader(void *owner)
{
    vmessclient_lstate_t *ls   = owner;
    line_t               *line = ls->line;
    tunnel_t             *t    = ls->tunnel;
    if (! lineCanStartWork(line, t) || ls->phase == kVmessClientPhaseClosed || ls->request_sent || ls->carrier_paused ||
        (ls->kind == kVmessClientLineKindUdpCarrier && ! lineCanStartWork(ls->application_line, t)))
        return;
    /* A pending carrier Pause has priority over an idle timer. Quiescence
     * cancels the wake, leaving cleanup to the application owner's drain. */
    if (ls->kind == kVmessClientLineKindUdpCarrier && ! tunnelDispatchCanStartBatch(line))
    {
        discard wloopDefer(getCurrentWorkerLoop(), &ls->due_wake, sendIdleHeader, ls);
        return;
    }
    sendDueRequest(t, line);
}

static void firstPayloadWindowNotified(void *owner, first_payload_window_event_t event)
{
    vmessclient_lstate_t *ls = owner;
    if (event == kFirstPayloadWindowDue)
        sendIdleHeader(owner);
    else if (lineCanStartWork(ls->line, ls->tunnel))
    {
        assert(event == kFirstPayloadWindowRearmFailed);
        vmessclientSetReason(ls, kVmessClientReasonAdmissionRefused);
        vmessclientCloseLine(ls->tunnel, ls->line, kVmessClientCloseInternal);
    }
}

void vmessclientStartNext(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    /* Direct Init runs in this slot's frame. A fresh UDP carrier queues
     * its Init until the application frame returns. In either case the
     * first request cannot arrive before the deadline is armed. */
    tunnelNextUpstreamInit(t, l);
    assert(! ls->request_sent);
    vmessclient_tstate_t *ts   = tunnelGetState(t);
    wloop_t              *loop = getWorkerLoop(lineGetWID(l));
    firstPayloadWindowStart(&ls->first_payload, loop, ts->first_payload_timeout_ms);
    switch (firstPayloadWindowArm(&ls->first_payload, loop, firstPayloadWindowNotified, ls))
    {
    case kFirstPayloadWindowArmDue:
        sendDueRequest(t, l);
        break;
    case kFirstPayloadWindowArmFailed:
        vmessclientSetReason(ls, kVmessClientReasonAdmissionRefused);
        vmessclientCloseLine(t, l, kVmessClientCloseInternal);
        break;
    case kFirstPayloadWindowArmed:
        break;
    }
}

void vmessclientOnNextEstablished(tunnel_t *t, line_t *l, vmessclient_lstate_t *ls)
{
    assert(ls->phase != kVmessClientPhaseClosed);
    assert(ls->kind != kVmessClientLineKindUdpApplication);
    if (ls->phase == kVmessClientPhaseEstablished && ls->kind == kVmessClientLineKindUdpCarrier)
        return;
    ls->phase = kVmessClientPhaseEstablished;
    tunnelPrevDownstreamEst(t, ls->kind == kVmessClientLineKindUdpCarrier ? ls->application_line : l);
}

void vmessclientSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kVmessClientLineKindUdpApplication);
    if (ls->phase == kVmessClientPhaseClosed)
        return;
    if (ls->kind == kVmessClientLineKindDirect)
    {
        if (paused)
            tunnelPrevDownstreamPause(t, l);
        else
            tunnelPrevDownstreamResume(t, l);
        return;
    }
    if (ls->carrier_paused == paused)
        return;
    line_t *application = ls->application_line;
    ls->carrier_paused  = paused;
    if (paused)
    {
        tunnelPrevDownstreamPause(t, application);
        return;
    }
    tunnelPrevDownstreamResume(t, application);
    sendDueRequest(t, l);
}

/* Only application Payload supplies a body. A first-write deadline can
 * send a header alone and immediately lose its slot. A UDP application
 * owns a separate carrier, with exactly one body per handoff. */
void vmessclientTransmit(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    vmessclient_tstate_t       *ts          = tunnelGetState(t);
    const bool                  header_only = buf == NULL;
    buffer_budget_reservation_t active      = {0};
    if (! header_only && ! vmessclientAdmitInput(ls, &buf, &active))
        return;

    do
    {
        size_t available = header_only ? 0 : sbufGetLength(buf);
        size_t take =
            ls->kind == kVmessClientLineKindUdpCarrier ? available : min(available, (size_t) VMESS_TCP_RECORD_SIZE);
        size_t capacity = ls->request_sent ? 0 : VMESS_REQUEST_WIRE_MAX;
        if (! header_only)
            capacity += take + vmessBodyMaxOverhead(ts->security, ts->options);
        buffer_pool_t *pool     = lineGetBufferPool(l);
        sbuf_t        *frame    = bufferpoolGetBestFit(pool, capacity, bufferpoolGetLargeBufferPadding(pool));
        size_t         prefix = 0, written = 0;
        if (! ls->request_sent && ! vmessclientCommitRequest(ls, sbufGetMutablePtr(frame), capacity, &prefix))
        {
            lineReuseBuffer(l, frame);
            vmessclientSetReason(ls, kVmessClientReasonProviderFailure);
            goto failed;
        }
        if (! header_only)
        {
            const uint32_t   ordinal = ls->output_crypto.counter;
            wcrypto_status_t status  = vmessBodySeal(&ls->output_crypto,
                                                    sbufGetRawPtr(buf),
                                                    take,
                                                    false,
                                                    sbufGetMutablePtr(frame) + prefix,
                                                    capacity - prefix,
                                                    &written);
            if (status != kWCryptoOk)
            {
                lineReuseBuffer(l, frame);
                vmessclientSetReason(ls,
                                     status == kVmessCounterExhausted ? kVmessClientReasonStrictExhaustion
                                                                      : kVmessClientReasonProviderFailure);
                goto failed;
            }
            size_t envelope = ts->packetaddr && ls->kind == kVmessClientLineKindUdpCarrier
                                  ? vmessPacketAddrHeaderSize(&ls->packet_target)
                                  : 0;
            atomicAddU64Explicit(&ts->stats.tx_application_bytes, take - envelope, memory_order_relaxed);
            if (! ls->output_crypto.raw)
                atomicIncU64Relaxed(&ts->stats.tx_records);
            if (ls->output_crypto.security != VMESS_SECURITY_NONE && ordinal == UINT16_MAX &&
                ts->counter_policy == kVmessCounterWrap)
                atomicIncU64Relaxed(&ts->stats.tx_wraps);

            sbufShiftRight(buf, take);
            bufferbudgetReservationSetBytes(&active, sbufGetLength(buf));
            if (sbufGetLength(buf) == 0)
            {
                lineReuseBuffer(l, buf);
                buf = NULL;
                bufferbudgetReservationRelease(&active);
            }
        }
        sbufSetLength(frame, prefix + written);
        atomicAddU64Explicit(&ts->stats.tx_wire_bytes, prefix + written, memory_order_relaxed);
        assert(buf == NULL || (! header_only && ls->kind == kVmessClientLineKindDirect));
        tunnelNextUpstreamPayload(t, l, frame);
    } while (buf != NULL);
    return;

failed:
    if (buf != NULL)
        lineReuseBuffer(l, buf);
    bufferbudgetReservationRelease(&active);
    vmessclientCloseLine(t, l, kVmessClientCloseInternal);
}
