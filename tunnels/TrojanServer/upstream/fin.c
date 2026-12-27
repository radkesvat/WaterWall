#include "internal.h"

void trojanserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    ls->orderly_finish        = true;
    if (ls->branch == kTrojanServerBranchFallback)
    {
        ls->phase = kTrojanServerPhaseClosing;
        fallbackReplayCloseFromPrev(&ls->fallback, l);
    }
}
