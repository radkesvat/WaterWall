#include "internal.h"

#include "loggers/network_logger.h"

void socks5clientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;

    if (ls->phase != kSocks5ClientPhaseEstablished)
    {
        ls->prev_paused = false;
        return;
    }

    tunnelNextUpstreamResume(t, ls->kind == kSocks5ClientLineKindUdpApplication ? ls->udp_line : l);
}
