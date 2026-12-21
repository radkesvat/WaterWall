#include "structure.h"

void tlsclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
    {
        return;
    }
    ls->next_paused = true;
    tunnelStartupPressure(&ls->startup, t, l, true);
}
