#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

input_result_t vmessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind != kVmessClientLineKindUdpApplication);
    if (ls->phase == kVmessClientPhaseClosed ||
        (ls->kind == kVmessClientLineKindUdpCarrier && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    stream_input_t *stream  = inputStream(input);
    const sbuf_t   *arrival = streamArrival(stream);
    if (arrival && sbufGetLength(arrival))
    {
        vmessclient_tstate_t *ts = tunnelGetState(t);
        atomicAddU64Explicit(&ts->stats.rx_wire_bytes, sbufGetLength(arrival), memory_order_relaxed);
        if (! ls->request_sent)
        {
            LOGW("VmessClient: closing connection: received wire data before request submission (incoming_bytes=%zu)",
                 (size_t) sbufGetLength(arrival));
            vmessclientSetReason(ls, kVmessClientReasonMalformedHeader);
            vmessclientCloseLine(t, l, kVmessClientCloseInternal);
            return kInputReady;
        }
    }
    streamDiscardEmpty(stream);
    return vmessclientReceive(t, l, input);
}
