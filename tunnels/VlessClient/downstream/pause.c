#include "internal.h"

void vlessclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    vlessclientSetNextPaused(t, l, true);
}
