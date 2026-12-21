#include "structure.h"

void realityclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kRealityClientPhaseTerminal)
        tunnelStartupPressure(&ls->startup, t, l, false);
}
