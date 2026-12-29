#include "internal.h"

void vmessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVmessServerPhaseFallback)
    {
        ls->phase = kVmessServerPhaseClosing;
        fallbackReplayCloseFromPrev(&ls->fallback, t, l);
    }
    else
        vmessserverFinishInput(ls);
}
