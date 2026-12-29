#include "internal.h"

void trojanserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanServerPhaseFallback)
    {
        fallbackReplayCloseFromPrev(&ls->fallback, t, l);
        return;
    }
    if (tunnelInputHasItem(t, l, true))
    {
        if (ls->line_kind != kTrojanServerLineKindClient || ls->phase != kTrojanServerPhaseUdp)
        {
            tunnelFailLine(t, l);
            return;
        }
        tunnelDeferFinish(t, l);
        trojanserverFinishUdp(t, l, ls);
        return;
    }
    ls->orderly_finish = true;
}
