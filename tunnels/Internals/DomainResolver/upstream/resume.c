#include "structure.h"

void domainresolverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    ls->packet_read_paused      = false;
    if (ls->phase != kDomainResolverPhaseOpen || ! ls->packet_read_pause_sent)
        return;
    ls->packet_read_pause_sent = false;
    tunnelPacketNextUpstreamResume(t, l);
}
