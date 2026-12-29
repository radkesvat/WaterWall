#include "structure.h"

void domainresolverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    ls->packet_write_paused     = false;
    domainresolverDrainPending(t, l);
}
