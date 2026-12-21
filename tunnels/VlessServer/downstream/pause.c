#include "internal.h"

void vlessserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVlessServerPhaseClosing))
    {
        return;
    }

    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        vlessserverSetUdpBackendPaused(t, l, true);
        return;
    }

    if (ls->phase == kVlessServerPhaseUdp)
    {
        return;
    }

    if (ls->phase == kVlessServerPhaseFallback)
    {
        fallbackReplayPressure(&ls->fallback, t, l, true);
        return;
    }
    tunnelPrevDownstreamPause(t, l);
}
