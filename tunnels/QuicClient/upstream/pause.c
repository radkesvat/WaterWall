#include "structure.h"

void quicclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    quicSetApplicationPaused(t, l, true);
}
