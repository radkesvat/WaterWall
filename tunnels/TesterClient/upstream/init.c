#include "structure.h"

#include "loggers/network_logger.h"

void testerclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("TesterClient: upstreamInit disabled");
    abortProgramNow(1);
}
