#include "internal.h"

void vlessclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);

    assert(ls->kind != kVlessClientLineKindUdpApplication);
    if (ls->kind == kVlessClientLineKindDirect)
        tunnelPrevDownstreamEst(t, l);
    else if (ls->peer && ! ls->udp_est_sent)
    {
        ls->udp_est_sent = true;
        tunnelPrevDownstreamEst(t, ls->peer);
    }
}
