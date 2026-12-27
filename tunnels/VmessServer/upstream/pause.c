#include "internal.h"

void vmessserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing || ls->next_finished))
    {
        return;
    }

    assert(ls->line_kind == kVmessServerLineKindClient);

    /* TCP and fallback relay immediately. Native UDP keeps pressure across
     * backend replacement. Packetaddr pauses the shared wire writer. */
    const bool udp      = ls->phase == kVmessServerPhaseUdpConnecting || ls->phase == kVmessServerPhaseUdpEstablished;
    ls->response_paused = ls->phase == kVmessServerPhaseWaitInitial || udp;

    if (UNLIKELY(ls->phase == kVmessServerPhaseFallback))
    {
        tunnel_t *fallback = ((vmessserver_tstate_t *) tunnelGetState(t))->fallback_tunnel;
        assert(fallback != NULL);
        tunnelUpstreamPause(fallback, l);
        return;
    }

    if (ls->phase == kVmessServerPhaseTcpConnecting || ls->phase == kVmessServerPhaseTcpEstablished)
    {
        assert(ls->tcp_service_line != NULL);
        tunnelNextUpstreamPause(t, ls->tcp_service_line);
        return;
    }

    if (udp && ! ls->packetaddr)
    {
        vmessserverNotifyUdpPermission(t, l);
    }
}
