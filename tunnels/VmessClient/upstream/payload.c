#include "../../Internals/proxy_stream.h"
#include "internal.h"
#include "tunnel_dispatch.h"

input_result_t vmessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    vmessclient_tstate_t *ts     = tunnelGetState(t);
    vmessclient_lstate_t *ls     = lineGetState(l, t);
    const size_t          length = inputLength(input);
    assert(ls->kind != kVmessClientLineKindUdpCarrier);
    const bool udp        = ls->kind == kVmessClientLineKindUdpApplication;
    const bool packetaddr = udp && ts->packetaddr;
    if (ls->phase == kVmessClientPhaseClosed || (length == 0 && ! packetaddr))
    {
        inputDrop(input);
        return kInputReady;
    }
    line_t               *next     = udp ? ls->carrier_line : l;
    if (udp && ! tunnelDispatchAdmitCallback(next, t))
    {
        inputDrop(input);
        return kInputReady;
    }
    vmessclient_lstate_t *next_ls = lineGetState(next, t);
    const size_t          envelope = packetaddr ? vmessPacketAddrHeaderSize(&next_ls->packet_target) : 0;
    if (udp && length > vmessBodyMaxPlaintext(ts->security, ts->options) - envelope)
    {
        vmessclientRecordReason(t, kVmessClientReasonUdpOversize, true);
        inputDrop(input);
        return kInputReady;
    }
    sbuf_t *buf = udp ? inputTake(input) : proxyTakeTcpPiece(input);
    if (! buf)
    {
        vmessclientSetReason(ls, kVmessClientReasonRetainedInput);
        return kInputReady;
    }
    assert(! sbufIsSplice(buf));
    if (packetaddr)
    {
        buffer_pool_t   *pool    = lineGetBufferPool(l);
        sbuf_t          *encoded = bufferpoolGetBestFit(pool, length + envelope, bufferpoolGetLargeBufferPadding(pool));
        size_t           written  = 0;
        wcrypto_status_t status   = vmessPacketAddrEncode(
            &next_ls->packet_target, sbufGetMutablePtr(encoded), sbufGetWritableCapacity(encoded), &written);
        assert(status == kWCryptoOk && written == envelope);
        discard status;
        memoryCopy(sbufGetMutablePtr(encoded) + written, sbufGetRawPtr(buf), length);
        sbufSetLength(encoded, (written + length));
        lineReuseBuffer(l, buf);
        buf = encoded;
    }
    if (vmessclientTransmit(t, next, buf) && ! udp && inputHasItem(input))
    {
        tunnelYieldInput(t, l, true);
        return kInputBlocked;
    }
    return kInputReady;
}
