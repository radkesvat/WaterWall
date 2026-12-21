#include "internal.h"

void socks5serverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Pause");
    socks5server_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        if (ls->phase != kSocks5ServerPhaseConnectStarting && ls->phase != kSocks5ServerPhaseTcpEstablished)
            return;
        tunnelPrevDownstreamPause(t, l);
        return;
    }
    if (ls->kind == kSocks5ServerLineKindNone)
        tunnelPrevDownstreamPause(t, l);
}
