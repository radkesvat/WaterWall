#include "structure.h"

#include "loggers/network_logger.h"

void speedtestclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("SpeedTestClient: upstream Finish is disabled");
    abortProgramNow(1);
}
