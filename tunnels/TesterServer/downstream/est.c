#include "structure.h"

#include "loggers/network_logger.h"

void testerserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    testerserver_tstate_t *ts = tunnelGetState(t);

    discard l;

    if (! ts->packet_mode)
    {
        LOGF("TesterServer: downstreamEst disabled");
        abortProgramNow(1);
    }
}
