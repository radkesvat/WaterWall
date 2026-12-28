#include "structure.h"

void domainresolverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    ls->packet_read_paused      = true;
    if (ls->phase != kDomainResolverPhaseOpen || ls->packet_read_pause_sent)
        return;
    ls->packet_read_pause_sent = true;
    tunnelPacketNextUpstreamPause(t, l);
}
