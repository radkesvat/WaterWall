#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Finish");
    socks5server_lstate_t *ls = lineGetState(l, t);

    switch (ls->kind)
    {
    case kSocks5ServerLineKindControlTcp:
        socks5serverCloseControlLineFromUpstream(t, l);
        return;

    case kSocks5ServerLineKindUdpClient:
        socks5serverCloseUdpClientLineFromUpstream(t, l);
        return;

    case kSocks5ServerLineKindUdpRemote:
        LOGF("Socks5Server: upstream Finish reached an owned UDP remote whose prev side was never initialized");
        abortProgramNow(1);

    case kSocks5ServerLineKindRejected:
        socks5serverLinestateDestroy(ls);
        return;

    case kSocks5ServerLineKindNone:
    default:
        socks5serverLinestateDestroy(ls);
        tunnelNextUpStreamFinish(t, l);
        return;
    }
}
