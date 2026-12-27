#include "internal.h"

void vmessserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing || ls->next_finished))
    {
        return;
    }

    assert(ls->line_kind == kVmessServerLineKindClient);

    ls->response_paused = false;

    if (UNLIKELY(ls->phase == kVmessServerPhaseFallback))
    {
        tunnel_t *fallback = ((vmessserver_tstate_t *) tunnelGetState(t))->fallback_tunnel;
        assert(fallback != NULL);
        tunnelUpstreamResume(fallback, l);
        return;
    }

    if (ls->phase == kVmessServerPhaseTcpConnecting || ls->phase == kVmessServerPhaseTcpEstablished)
    {
        assert(ls->tcp_service_line != NULL);
        tunnelNextUpstreamResume(t, ls->tcp_service_line);
        return;
    }

    if (ls->packetaddr)
    {
        vmessserverSchedulePacketReplies(ls);
        return;
    }

    if (bufferqueueGetEntryCount(&ls->pending_down) != 0 && ! vmessserverDrainResponse(t, l, false))
    {
        return;
    }
    ls = lineGetState(l, t);
    if (ls->response_paused)
        return;

    if (ls->phase == kVmessServerPhaseUdpConnecting || ls->phase == kVmessServerPhaseUdpEstablished)
    {
        vmessserverNotifyUdpPermission(t, l);
    }
}
