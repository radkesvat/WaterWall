#include "structure.h"

void tlsserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
        return;

    ls->prev_paused = true;
    if (ls->fallback_mode)
        tunnelNextUpstreamPause(t, l);
    else if (ls->protected_init_sent)
        tlsserverPauseBackend(t, l);
}
