#include "structure.h"

#include "loggers/network_logger.h"

void testerserverTunnelDownstreamInit(tunnel_t *t, line_t *l)
{
    testerserver_tstate_t *ts = tunnelGetState(t);
    testerserver_lstate_t *ls = lineGetState(l, t);

    if (! ts->packet_mode)
    {
        LOGF("TesterServer: downstreamInit disabled");
        abortProgramNow(1);
    }

    testerserverPreparePacketLine(ls);

    ls->response_to_next = true;
    tunnelNextUpstreamEst(t, l);
}
