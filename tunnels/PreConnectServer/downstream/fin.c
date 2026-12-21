#include "structure.h"

void preconnectserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    preconnectserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
