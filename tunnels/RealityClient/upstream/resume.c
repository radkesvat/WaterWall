#include "structure.h"

void realityclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
    {
        return;
    }
    if (ls->phase != kRealityClientPhaseRealityActive)
    {
        ls->read_paused = false;
        return;
    }
    tunnelNextUpstreamResume(t, l);
}
