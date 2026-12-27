#include "internal.h"

#include "loggers/network_logger.h"

void socks5clientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;

    if (ls->phase != kSocks5ClientPhaseEstablished)
    {
        /* The control or direct transport still owes negotiation replies. */
        ls->prev_paused = true;
        return;
    }

    tunnelNextUpstreamPause(t, ls->kind == kSocks5ClientLineKindUdpApplication ? ls->udp_line : l);
}
