#include "structure.h"

void routerTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    router_lstate_t *ls = lineGetState(l, t);

    ls->input.pending_pause = false;
    if (ls->selected != NULL)
        tunnelUpstreamResume(ls->selected, l);
}
