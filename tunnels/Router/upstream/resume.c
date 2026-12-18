#include "structure.h"

void routerTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    router_lstate_t *ls = lineGetState(l, t);

    ls->input.pending_pause = false;
    if (ls->selected != NULL)
        tunnelUpStreamResume(ls->selected, l);
}
