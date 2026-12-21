#include "structure.h"

void quicclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    quicSetCarrierPaused(t, l, true);
}
