#include "structure.h"

void realityserverTunnelDownStreamEst(tunnel_t *t, line_t *source)
{
    line_t *l = realityserverFrontend(t, source);
    if (l == NULL)
        return;
    tunnelPrevDownStreamEst(t, l);
}
