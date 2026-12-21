#include "structure.h"

#include "loggers/network_logger.h"

void testerclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("TesterClient: upstreamFinish disabled");
    abortProgramNow(1);
}
