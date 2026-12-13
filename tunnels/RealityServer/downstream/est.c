#include "structure.h"

void realityserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (! realityserverDownstreamIsOpen(ls))
    {
        return;
    }
    tunnelPrevDownStreamEst(t, l);
}
