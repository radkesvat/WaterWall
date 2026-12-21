#include "structure.h"

void realityserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->terminal_closing)
    {
        return;
    }

    ls->pending_protected_pause = false;
    if (ls->mode == kRealityServerModeAuthorized)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }

    if (ls->peer != NULL)
    {
        tunnelNextUpstreamResume(t, ls->peer);
    }
}
