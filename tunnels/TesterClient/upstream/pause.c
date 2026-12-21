#include "structure.h"

#include "loggers/network_logger.h"

void testerclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("TesterClient: upstreamPause disabled");
    abortProgramNow(1);
}
