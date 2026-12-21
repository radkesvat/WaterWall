#include "structure.h"

#include "loggers/network_logger.h"

void testerclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("TesterClient: upstreamResume disabled");
    abortProgramNow(1);
}
