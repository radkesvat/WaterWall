#include "internal.h"

void trojanclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);

    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
        tunnelPrevDownstreamEst(t, l);
    else if (ls->peer && ! ls->udp_est_sent)
    {
        ls->udp_est_sent = true;
        tunnelPrevDownstreamEst(t, ls->peer);
    }
}
