#include "internal.h"

void trojanserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    trojanserverCloseLineFromDownstream(t, l);
}
