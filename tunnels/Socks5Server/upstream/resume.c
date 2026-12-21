#include "internal.h"

void socks5serverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Resume");
    socks5server_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        ls->pending_read_pause = false;
        if (ls->phase != kSocks5ServerPhaseConnectStarting && ls->phase != kSocks5ServerPhaseTcpEstablished)
            return;
        tunnelNextUpstreamResume(t, l);
        return;
    }
    if (ls->kind == kSocks5ServerLineKindNone)
        tunnelNextUpstreamResume(t, l);
}
