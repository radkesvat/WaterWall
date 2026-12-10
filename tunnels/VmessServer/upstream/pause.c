#include "internal.h"

void vmessserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing || ls->next_finished))
    {
        return;
    }

    assert(ls->line_kind == kVmessServerLineKindClient);

    ls->response_paused = true;

    if (UNLIKELY(ls->phase == kVmessServerPhaseFallback))
    {
        tunnel_t *fallback = ((vmessserver_tstate_t *) tunnelGetState(t))->fallback_tunnel;
        assert(fallback != NULL);
        tunnelUpStreamPause(fallback, l);
        return;
    }

    if (ls->phase == kVmessServerPhaseTcpConnecting || ls->phase == kVmessServerPhaseTcpEstablished)
    {
        assert(ls->tcp_service_line != NULL);
        tunnelNextUpStreamPause(t, ls->tcp_service_line);
        return;
    }

    if (ls->phase == kVmessServerPhaseUdpConnecting || ls->phase == kVmessServerPhaseUdpEstablished)
    {
        vmessserverNotifyUdpPermission(t, l);
    }
}
