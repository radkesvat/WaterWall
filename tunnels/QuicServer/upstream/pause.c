#include "structure.h"

void quicserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    quicSetCarrierPaused(t, l, true);
}
