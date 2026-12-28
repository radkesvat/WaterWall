#include "auth.h"
#include "internal.h"

input_result_t vmessserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    vmessserver_lstate_t *ls = lineGetState(line, t);
    assert(ls->line_kind == kVmessServerLineKindClient);
    if (ls->phase == kVmessServerPhaseFallback)
    {
        vmessserverSendFallbackPayload(t, line, ls);
        return kInputReady;
    }
    /* A relay can flush its last same-line bytes before forwarding Finish.
     * Once the loop quiesces a separate service cannot accept that data. */
    if (ls->phase == kVmessServerPhaseClosing || ls->closing_output || ls->next_finished ||
        UNLIKELY(wloopIsQuiescing(getCurrentWorkerLoop()) ||
                 workerGetLifecycle(getCurrentWorker()) >= kWorkerLifecycleQuiesced))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    stream_input_t *stream  = inputStream(input);
    const sbuf_t   *arrival = streamArrival(stream);
    if (arrival && sbufGetLength(arrival))
    {
        const size_t size = sbufGetLength(arrival);
        atomicAddU64(&((vmessserver_tstate_t *) tunnelGetState(t))->stats.rx_wire_bytes, size);
        if (ls->phase == kVmessServerPhaseWaitInitial &&
            (size > kVmessServerMaxUnauthBytes - ls->unauth_bytes || ! vmessserverAuthAdmitInput(ls, size)))
        {
            vmessserverReason(ls, kVmessServerReasonAdmission);
            tunnelCloseFrom(t, line);
            return kInputReady;
        }
    }
    streamDiscardEmpty(stream);
    /* An authentication turn can already be waiting on an earlier handoff.
     * Later input remains behind that suffix until its one-shot wake. */
    if (ls->waiting_for_remote || tunnelNotifyPending(t, line, true, kNotifyTurn | kNotifyIdle))
        return kInputBlocked;
    return vmessserverProcessInput(t, line, input);
}
