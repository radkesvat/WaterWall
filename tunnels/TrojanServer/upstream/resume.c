#include "internal.h"

void trojanserverTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    trojanserverSetPrevPaused(t, l, false);
}
