#include "internal.h"

void trojanserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    trojanserverCloseLineFromUpstream(t, l);
}
