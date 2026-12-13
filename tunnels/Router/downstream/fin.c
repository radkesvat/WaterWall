#include "structure.h"

void routerTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    router_lstate_t *ls = lineGetState(l, t);

    routerLinestateDestroy(l, ls);
    tunnelPrevDownStreamFinish(t, l);
}
