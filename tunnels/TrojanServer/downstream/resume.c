#include "internal.h"

void trojanserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    trojanserverSetNextPaused(t, l, false);
}
