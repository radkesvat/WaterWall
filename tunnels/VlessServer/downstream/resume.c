#include "internal.h"

void vlessserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVlessServerPhaseClosing))
    {
        return;
    }

    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        vlessserverSetUdpBackendPaused(t, l, false);
        return;
    }

    if (ls->phase == kVlessServerPhaseUdp)
    {
        return;
    }

    if (ls->phase == kVlessServerPhaseFallback)
    {
        fallbackReplayPressure(&ls->fallback, t, l, false);
        return;
    }
    tunnelPrevDownstreamResume(t, l);
}
