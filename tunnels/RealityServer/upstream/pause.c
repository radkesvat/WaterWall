#include "structure.h"

void realityserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->terminal_closing)
    {
        return;
    }

    if (ls->mode == kRealityServerModeAuthorized)
    {
        ls->pending_protected_pause = false;
        tunnelNextUpstreamPause(t, l);
        return;
    }

    ls->pending_protected_pause = true;
    if (ls->peer != NULL)
    {
        tunnelNextUpstreamPause(t, ls->peer);
    }
}
