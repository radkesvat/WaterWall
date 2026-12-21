#include "internal.h"

void trojanclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    trojanclientSetNextPaused(t, l, false);
}
