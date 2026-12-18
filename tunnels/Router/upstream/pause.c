#include "structure.h"

void routerTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    router_lstate_t *ls = lineGetState(l, t);

    ls->input.pending_pause = ls->selected == NULL;
    if (ls->selected != NULL)
        tunnelUpStreamPause(ls->selected, l);
}
