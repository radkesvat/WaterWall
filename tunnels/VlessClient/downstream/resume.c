#include "internal.h"

void vlessclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    vlessclientSetNextPaused(t, l, false);
}
