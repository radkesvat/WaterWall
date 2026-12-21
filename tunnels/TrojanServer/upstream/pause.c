#include "internal.h"

void trojanserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    trojanserverSetPrevPaused(t, l, true);
}
