#include "structure.h"

void quicclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    quicSetApplicationPaused(t, l, false);
}
