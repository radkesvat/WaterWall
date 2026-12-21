#include "internal.h"

void vmessclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    vmessclientSetNextPaused(t, l, false);
}
