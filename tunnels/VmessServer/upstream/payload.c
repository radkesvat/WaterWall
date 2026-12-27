#include "auth.h"
#include "internal.h"

void vmessserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->line_kind == kVmessServerLineKindClient);
    if (ls->phase == kVmessServerPhaseClosing || ls->closing_output || ls->next_finished)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    if (ls->phase == kVmessServerPhaseFallback)
    {
        discard vmessserverSendFallbackPayload(t, line, ls, buf);
        return;
    }
    /* A relay can flush its last same-line bytes before forwarding Finish.
     * Once the loop quiesces a separate service cannot accept that data,
     * even if its owner has yet to publish the worker's Quiesced stage. */
    if (UNLIKELY(wloopIsQuiescing(getCurrentWorkerLoop()) ||
                 workerGetLifecycle(getCurrentWorker()) >= kWorkerLifecycleQuiesced))
    {
        lineReuseBuffer(line, buf);
        return;
    }
    size_t size = sbufGetLength(buf);
    atomicAddU64(&((vmessserver_tstate_t *) tunnelGetState(t))->stats.rx_wire_bytes, size);
    if (size == 0)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    if (ls->phase == kVmessServerPhaseWaitInitial &&
        (size > kVmessServerMaxUnauthBytes - ls->unauth_bytes || ! vmessserverAuthAdmitInput(ls, size)))
        goto refused;
    if (size > kVmessServerMaxPendingBytes - ls->input_bytes || ! bufferqueueTryPushBack(&ls->pending_up, &buf))
        goto refused;
    ls->input_bytes += size;
    vmessserverProcessInput(t, line);
    return;
refused:
    vmessserverReason(ls, kVmessServerReasonAdmission);
    lineReuseBuffer(line, buf);
    if (ls->tcp_service_line)
        tunnelFailLine(t, line);
    else
        tunnelCloseFrom(t, line);
}
