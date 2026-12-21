#include "structure.h"

void quicserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    quicSetApplicationPaused(t, l, false);
}
