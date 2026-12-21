#include "internal.h"

void trojanserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    trojanserverSetPrevPaused(t, l, false);
}
