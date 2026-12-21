#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverTunnelUpstreamEst(tunnel_t *t, line_t *l)
{
    socks5serverRequireCurrentLineWorker(l, "upstream Est");
    discard t;
    LOGF("Socks5Server: UpstreamEst is disabled");
    abortProgramNow(1);
}
