#include "structure.h"

#include "loggers/network_logger.h"

void ctpTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("ConnectionToPackets: unexpected upstream Pause on the packet line");
    abortProgramNow(1);
}
