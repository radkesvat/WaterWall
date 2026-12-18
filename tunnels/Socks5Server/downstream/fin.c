#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "downstream Finish");
    socks5server_lstate_t *ls = lineGetState(l, t);

    if (ls->kind == kSocks5ServerLineKindUdpRemote)
    {
        socks5serverCleanup(t, l);
        return;
    }

    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        // A backend rejection before CONNECT success still owes a failure reply before Finish.
        socks5serverCloseControlLineFromDownstream(t, l);
        return;
    }

    if (ls->kind == kSocks5ServerLineKindUdpClient || ls->kind == kSocks5ServerLineKindRejected)
    {
        LOGF("Socks5Server: downstream Finish reached a UDP line whose next side was never initialized");
        abortProgramNow(1);
    }

    socks5serverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
}
