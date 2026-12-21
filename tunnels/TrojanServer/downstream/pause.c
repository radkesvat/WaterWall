#include "internal.h"

void trojanserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    trojanserverSetNextPaused(t, l, true);
}
