#include "structure.h"

void realityserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    const realityserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->visitor_link)
        realityserverHandleDownstreamFinish(t, l);
}
