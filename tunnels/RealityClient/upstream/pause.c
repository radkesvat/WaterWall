#include "structure.h"

void realityclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
    {
        return;
    }
    tunnelNextUpstreamPause(t, l);
}
