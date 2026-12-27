#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

void vmessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kVmessClientLineKindUdpApplication);
    if (ls->phase == kVmessClientPhaseClosed || sbufGetLength(buf) == 0 ||
        (ls->kind == kVmessClientLineKindUdpCarrier && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    vmessclient_tstate_t *ts = tunnelGetState(t);
    atomicAddU64Explicit(&ts->stats.rx_wire_bytes, sbufGetLength(buf), memory_order_relaxed);
    if (! ls->request_sent)
    {
        LOGW("VmessClient: closing connection: received wire data before request submission (incoming_bytes=%zu)",
             sbufGetLength(buf));
        lineReuseBuffer(l, buf);
        vmessclientSetReason(ls, kVmessClientReasonMalformedHeader);
        vmessclientCloseLine(t, l, kVmessClientCloseInternal);
        return;
    }
    if (vmessclientAdmitInput(ls, &buf, NULL))
        vmessclientReceive(t, l);
}
