#include "structure.h"

void quicserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    quicSetApplicationPaused(t, l, true);
}
