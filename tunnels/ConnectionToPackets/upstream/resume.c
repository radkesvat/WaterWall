#include "structure.h"

#include "loggers/network_logger.h"

void ctpTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("ConnectionToPackets: unexpected upstream Resume on the packet line");
    abortProgramNow(1);
}
