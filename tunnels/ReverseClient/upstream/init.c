#include "structure.h"

#include "loggers/network_logger.h"

void reverseclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("ReverseClient: Upstream Init is disabled");
    abortProgramNow(1);
}
