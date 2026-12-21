#include "structure.h"

void routerTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    router_lstate_t *ls       = lineGetState(l, t);
    tunnel_t        *selected = ls->selected;
    routerLinestateDestroy(l, ls);
    if (selected != NULL)
        tunnelUpstreamFinish(selected, l);
}
