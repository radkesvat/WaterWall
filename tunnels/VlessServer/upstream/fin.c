#include "internal.h"

void vlessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    ls->orderly_finish       = true;
    if (ls->phase == kVlessServerPhaseFallback)
    {
        ls->phase = kVlessServerPhaseClosing;
        fallbackReplayCloseFromPrev(&ls->fallback, l);
    }
}
