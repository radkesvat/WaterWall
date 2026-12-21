#include "internal.h"

void vlessserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    vlessserverCloseLineFromDownstream(t, l);
}
