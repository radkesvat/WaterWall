#include "structure.h"

void quicserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    quicSetCarrierPaused(t, l, false);
}
