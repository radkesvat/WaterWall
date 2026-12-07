#include "internal.h"

#include "loggers/network_logger.h"

void socks5clientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;

    if (ls->kind == kSocks5ClientLineKindUdpApplication)
    {
        ls->prev_paused = true;
        line_t *udp_l = ls->udp_line;
        if (udp_l != NULL && lineIsAlive(udp_l))
        {
            discard lineCallWithRef(udp_l, tunnelNextUpStreamPause, t);
        }
        return;
    }

    tunnelNextUpStreamPause(t, l);
}
