#include "structure.h"

#include "loggers/network_logger.h"

void speedtestserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("SpeedTestServer: downstream Resume is disabled");
    abortProgramNow(1);
}
