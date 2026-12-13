#include "internal.h"

void trojanserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    trojanserverSetPrevPaused(t, l, true);
}
