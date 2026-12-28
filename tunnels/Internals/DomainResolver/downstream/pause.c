#include "structure.h"

void domainresolverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    ls->packet_write_paused     = true;
    domainresolverUpdatePacketPressure(t, l);
}
