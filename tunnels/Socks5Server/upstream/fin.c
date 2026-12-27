#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Finish");
    socks5server_lstate_t *ls = lineGetState(l, t);

    if (ls->kind == kSocks5ServerLineKindUdpRemote)
    {
        LOGF("Socks5Server: upstream Finish reached an owned UDP remote whose prev side was never initialized");
        abortProgramNow(1);
    }
    if (l->is_packet_line)
    {
        socks5serverLinestateDestroy(ls);
        tunnelNextUpstreamFinish(t, l);
    }
}
