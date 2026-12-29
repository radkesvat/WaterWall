#include "internal.h"

void vlessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessServerPhaseFallback)
    {
        fallbackReplayCloseFromPrev(&ls->fallback, t, l);
        return;
    }
    if (tunnelInputHasItem(t, l, true))
    {
        if (ls->phase != kVlessServerPhaseUdp)
        {
            tunnelFailLine(t, l);
            return;
        }
        tunnelDeferFinish(t, l);
        vlessserverFinishInput(t, l, ls);
        return;
    }
    ls->orderly_finish = true;
}
