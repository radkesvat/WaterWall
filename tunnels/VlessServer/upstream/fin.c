#include "internal.h"

void vlessserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vlessserverCloseLineFromUpstream(t, l);
}
