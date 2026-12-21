#include "structure.h"

void keepaliveserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
