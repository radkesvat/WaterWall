#include "internal.h"

void socks5clientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;
    if (ls->kind == kSocks5ClientLineKindDirect)
    {
        tunnelPrevDownstreamEst(t, l);
    }
    else if (ls->kind == kSocks5ClientLineKindUdpControl && ! ls->control_est_forwarded)
    {
        ls->control_est_forwarded = true;
        tunnelPrevDownstreamEst(t, ls->application_line);
    }
}
