#include "structure.h"

void keepaliveserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
