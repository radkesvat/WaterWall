#include "internal.h"

void trojanclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    trojanclientSetNextPaused(t, l, true);
}
