#include "structure.h"

void quicclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    quicSetCarrierPaused(t, l, false);
}
