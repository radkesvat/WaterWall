#include "structure.h"

void realityserverTunnelDownstreamResume(tunnel_t *t, line_t *source)
{
    line_t *l = realityserverFrontend(t, source);
    if (l == NULL)
        return;
    realityserver_lstate_t *ls           = lineGetState(l, t);
    const bool              is_protected = ls->mode == kRealityServerModeAuthorized;
    if (is_protected)
        ls->protected_read_paused = false;
    ls->frontend_read_paused = false;
    tunnelPrevDownstreamResume(t, l);
}
