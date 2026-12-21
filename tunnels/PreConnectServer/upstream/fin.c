#include "structure.h"

void preconnectserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    preconnectserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
