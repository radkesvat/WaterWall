#include "internal.h"

void vmessclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    vmessclientSetNextPaused(t, l, true);
}
