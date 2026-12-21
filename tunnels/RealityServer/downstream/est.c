#include "structure.h"

void realityserverTunnelDownstreamEst(tunnel_t *t, line_t *source)
{
    line_t *l = realityserverFrontend(t, source);
    if (l == NULL)
        return;
    tunnelPrevDownstreamEst(t, l);
}
