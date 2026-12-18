#include "structure.h"

void realityserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (ls->visitor_link != NULL)
        realityserverVisitorFinished(t, l);
    else
        realityserverHandleDownstreamFinish(t, l);
}
