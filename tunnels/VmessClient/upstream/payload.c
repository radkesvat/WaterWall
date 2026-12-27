#include "internal.h"
#include "tunnel_dispatch.h"

void vmessclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vmessclient_tstate_t *ts     = tunnelGetState(t);
    vmessclient_lstate_t *ls     = lineGetState(l, t);
    size_t                length = sbufGetLength(buf);
    assert(ls->kind != kVmessClientLineKindUdpCarrier);
    const bool udp        = ls->kind == kVmessClientLineKindUdpApplication;
    const bool packetaddr = udp && ts->packetaddr;
    if (ls->phase == kVmessClientPhaseClosed || (length == 0 && ! packetaddr))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    line_t               *next     = udp ? ls->carrier_line : l;
    if (udp && ! tunnelDispatchAdmitCallback(next, t))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    vmessclient_lstate_t *next_ls = lineGetState(next, t);
    const size_t          envelope = packetaddr ? vmessPacketAddrHeaderSize(&next_ls->packet_target) : 0;
    if (udp && length > vmessBodyMaxPlaintext(ts->security, ts->options) - envelope)
    {
        vmessclientRecordReason(t, kVmessClientReasonUdpOversize, true);
        lineReuseBuffer(l, buf);
        return;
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
    vmessclientTransmit(t, next, buf);
}
