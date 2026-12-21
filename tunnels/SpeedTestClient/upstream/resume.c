#include "structure.h"

#include "loggers/network_logger.h"

void speedtestclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("SpeedTestClient: upstream Resume is disabled");
    abortProgramNow(1);
}
