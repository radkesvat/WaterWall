#include "structure.h"

#include "loggers/network_logger.h"

void speedtestserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("SpeedTestServer: downstream Pause is disabled");
    abortProgramNow(1);
}
