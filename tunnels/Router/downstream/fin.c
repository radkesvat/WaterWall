#include "structure.h"

void routerTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    routerCleanup(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
