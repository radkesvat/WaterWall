#include "internal.h"

void vmessserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing))
    {
        return;
    }

    if (ls->line_kind == kVmessServerLineKindUdpRemote)
    {
        vmessserverSetUdpBackendPaused(t, l, false);
        return;
    }

    if (ls->phase == kVmessServerPhaseUdpConnecting || ls->phase == kVmessServerPhaseUdpEstablished)
    {
        return;
    }

    if (ls->line_kind == kVmessServerLineKindTcpService)
    {
        assert(ls->client_line != NULL);
        vmessserver_lstate_t *client = lineGetState(ls->client_line, t);
        tunnelInputHoldPressure(&client->input_hold, t, ls->client_line, true, false);
        return;
    }
    if (ls->phase == kVmessServerPhaseFallback)
    {
        fallbackReplayPressure(&ls->fallback, t, l, false);
        return;
    }
    tunnelPrevDownstreamResume(t, l);
}
