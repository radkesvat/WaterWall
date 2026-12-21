#include "internal.h"

void socks5clientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5client_lstate_t *ls = lineGetState(l, t);

    assert(ls->kind != kSocks5ClientLineKindUdpControl && ls->kind != kSocks5ClientLineKindUdpRelay);
    if (ls->phase == kSocks5ClientPhaseClosing)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->kind == kSocks5ClientLineKindUdpApplication)
    {
        socks5clientForwardUdpApplicationPayload(t, l, ls, buf);
        return;
    }

    assert(ls->phase == kSocks5ClientPhaseEstablished);
    if (sbufGetLength(buf) == 0)
        lineReuseBuffer(l, buf);
    else
        tunnelNextUpStreamPayload(t, l, buf);
}
