#include "internal.h"

void socks5serverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Resume");
    socks5server_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        if (ls->phase != kSocks5ServerPhaseConnectStarting && ls->phase != kSocks5ServerPhaseTcpEstablished)
            return;
        tunnelPrevDownstreamResume(t, l);
        return;
    }
    if (ls->kind == kSocks5ServerLineKindNone)
        tunnelPrevDownstreamResume(t, l);
}
