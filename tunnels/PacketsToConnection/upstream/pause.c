#include "structure.h"

#include "loggers/network_logger.h"

void ptcTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("PacketsToConnection: unexpected upstream Pause on the packet line");
    abortProgramNow(1);
}
