#include "internal.h"

void vmessserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing))
    {
        return;
    }

    if (ls->line_kind == kVmessServerLineKindUdpRemote || ls->line_kind == kVmessServerLineKindTcpService)
    {
        vmessserverOnSelectedEstablished(t, l, ls);
        return;
    }

    assert(ls->phase == kVmessServerPhaseFallback);
    tunnelPrevDownstreamEst(t, l);
}
