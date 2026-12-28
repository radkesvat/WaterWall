#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"

/* Authenticate the length before inspecting the complete bounded envelope.
 * Keep both in the delivered input until the header has been accepted. */
static int readResponse(vmessclient_lstate_t *ls, stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    if (available < 18)
        return 0;
    if (! ls->response_length)
    {
        const uint8_t *prefix = streamPeek(stream, 18);
        if (! prefix ||
            vmessResponseLengthOpen(ls->response_key, ls->response_iv, prefix, &ls->response_length) != kWCryptoOk)
            return -1;
    }
    const size_t total = 18 + ls->response_length + 16;
    if (available < total)
        return 0;
    const uint8_t *header = streamPeek(stream, total);
    if (! header ||
        vmessResponseHeaderOpen(
            ls->response_key, ls->response_iv, ls->response_marker, header + 18, ls->response_length + 16) !=
            kWCryptoOk)
        return -1;
    streamConsume(stream, total);
    ls->response_complete = true;
    memorySecureZero(ls->response_key, sizeof(ls->response_key));
    memorySecureZero(ls->response_iv, sizeof(ls->response_iv));
    return 1;
}

static input_result_t drainRecords(tunnel_t *t, line_t *l, line_t *application, vmessclient_lstate_t *ls,
                                   input_t *input, bool finishing)
{
    vmessclient_tstate_t *ts        = tunnelGetState(t);
    stream_input_t       *stream    = inputStream(input);
    const size_t          initial   = streamAvailable(stream);
    unsigned              remaining = kVmessClientUdpBurst;
    /* A prepared zero-body EOF can resume with no bytes on the cursor. */
    while (streamAvailable(stream) || ls->input_crypto.pending)
    {
        if (! ls->input_crypto.raw)
        {
            const vmess_record_status_t status = vmessRecordPrepare(&ls->input_crypto, stream);
            if (status == kVmessRecordNeedMore)
                return kInputReady;
            if (status != kVmessRecordReady)
            {
                vmessclientSetReason(ls,
                                     status == kVmessRecordLengthError ? kVmessClientReasonLengthFailure
                                                                       : kVmessClientReasonRetainedInput);
                goto close;
            }
        }
        const bool spent = ! remaining || initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes;
        if (application != l)
        {
            if (proxyClientYieldUdp(t, l, application, kVmessClientUdpBurst, spent, finishing))
                return kInputBlocked;
        }
        else if (spent)
        {
            if (finishing)
            {
                if (! tunnelRequestTurn(t, l, false, true))
                    tunnelFailLine(t, l);
            }
            else
                tunnelYieldInput(t, l, false);
            return kInputBlocked;
        }
        --remaining;
        if (ls->input_crypto.raw)
        {
            const size_t amount = min(inputLength(input), (size_t) kTunnelPayloadHandoffBytes);
            sbuf_t      *out    = streamTakeBytes(stream, amount);
            if (! out)
                return kInputReady;
            atomicAddU64Explicit(&ts->stats.rx_application_bytes, amount, memory_order_relaxed);
            tunnelPrevDownstreamPayload(t, l, out);
            continue;
        }
        const uint32_t        ordinal = ls->input_crypto.counter;
        vmess_record_result_t result  = vmessRecordTake(&ls->input_crypto, stream, lineGetBufferPool(l));
        if (result.status == kVmessRecordBodyError || result.status == kVmessRecordLimitError)
        {
            vmessclientSetReason(ls,
                                 result.status == kVmessRecordBodyError ? kVmessClientReasonBodyFailure
                                                                        : kVmessClientReasonRetainedInput);
            goto close;
        }
        atomicIncU64Relaxed(&ts->stats.rx_records);
        if (ls->input_crypto.security != VMESS_SECURITY_NONE && ordinal == UINT16_MAX &&
            ts->counter_policy == kVmessCounterWrap)
            atomicIncU64Relaxed(&ts->stats.rx_wraps);
        if (result.status == kVmessRecordEof)
            goto close;
        sbuf_t *out     = result.payload;
        bool    deliver = true;
        if (ts->packetaddr && ls->kind == kVmessClientLineKindUdpCarrier)
        {
            vmess_packet_addr_t source;
            size_t              envelope = 0;
            if (vmessPacketAddrDecode(sbufGetRawPtr(out), sbufGetLength(out), &source, &envelope) != kWCryptoOk)
            {
                lineReuseBuffer(l, out);
                vmessclientSetReason(ls, kVmessClientReasonMalformedPacketAddr);
                goto close;
            }
            if (source.address_type != ls->packet_target.address_type || source.port != ls->packet_target.port ||
                memoryCompare(source.address, ls->packet_target.address, source.address_type == 1 ? 4 : 16) != 0)
            {
                vmessclientRecordReason(t, kVmessClientReasonUnexpectedSource, true);
                lineReuseBuffer(l, out);
                deliver = false;
            }
            else
                sbufShiftRight(out, envelope);
        }
        if (deliver)
        {
            atomicAddU64Explicit(&ts->stats.rx_application_bytes, sbufGetLength(out), memory_order_relaxed);
            tunnelPrevDownstreamPayload(t, application, out);
            if (application->aborting)
                return kInputReady;
        }
        if (ls->input_crypto.security != VMESS_SECURITY_NONE && ts->counter_policy == kVmessCounterStrict &&
            ls->input_crypto.counter > UINT16_MAX)
        {
            vmessclientSetReason(ls, kVmessClientReasonStrictExhaustion);
            goto close;
        }
    }
    return kInputReady;
close:
    if (finishing)
    {
        if (ls->input_crypto.ended ||
            (ls->input_crypto.counter_policy == kVmessCounterStrict && ls->input_crypto.counter > UINT16_MAX))
        {
            vmessclientCloseLine(t, l, kVmessClientCloseFromNext);
            tunnelCompleteFinish(t, l);
        }
        else
            tunnelFailLine(t, l);
    }
    else
        vmessclientCloseLine(t, l, kVmessClientCloseInternal);
    return kInputReady;
}

input_result_t vmessclientReceive(tunnel_t *t, line_t *l, input_t *input)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->response_complete)
    {
        int result = readResponse(ls, inputStream(input));
        if (result < 0)
        {
            vmessclientSetReason(ls, kVmessClientReasonMalformedHeader);
            vmessclientCloseLine(t, l, kVmessClientCloseInternal);
        }
        if (result <= 0)
            return kInputReady;
    }
    line_t *application = ls->kind == kVmessClientLineKindUdpCarrier ? ls->application_line : l;
    return drainRecords(t, l, application, ls, input, false);
}

void vmessclientFinishInput(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->response_complete)
    {
        vmessclientSetReason(ls, kVmessClientReasonMalformedHeader);
        tunnelFailLine(t, l);
        return;
    }
    line_t *application = ls->kind == kVmessClientLineKindUdpCarrier ? ls->application_line : l;
    if (application == l || tunnelDispatchAdmitCallback(application, t))
    {
        input_t *input = tunnelInput(t, l, false);
        if (drainRecords(t, l, application, ls, input, true) == kInputBlocked || ! tunnelFinishIsDeferred(t, l))
            return;
        if (ls->input_crypto.pending || inputHasItem(input))
        {
            vmessclientSetReason(
                ls, ls->input_crypto.pending ? kVmessClientReasonBodyFailure : kVmessClientReasonLengthFailure);
            tunnelFailLine(t, l);
            return;
        }
    }
    vmessclientCloseLine(t, l, kVmessClientCloseFromNext);
    tunnelCompleteFinish(t, l);
}

void vmessclientProgress(tunnel_t *t, line_t *line)
{
    vmessclient_lstate_t *ls = lineGetState(line, t);
    if (ls->carrier_line)
    {
        proxyClientApplicationProgress(t, line, ls->carrier_line);
        return;
    }
    if (tunnelFinishIsDeferred(t, line))
    {
        vmessclientFinishInput(t, line);
        return;
    }
    if (! ls->application_line)
        return;
    pairedPressureProgress(t, line, ls->application_line, true);
    if (tunnelNotified(t, line, true, kNotifyPressure) && firstPayloadWindowIsDue(&ls->first_payload))
        vmessclientSendIdleHeader(ls);
}
