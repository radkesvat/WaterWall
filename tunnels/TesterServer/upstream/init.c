#include "structure.h"

#include "loggers/network_logger.h"

void testerserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    testerserver_lstate_t *ls = lineGetState(l, t);

    if (l->is_packet_line)
        testerserverPreparePacketLine(ls);
    else
        *ls = (testerserver_lstate_t) {0};
    tunnelPrevDownstreamEst(t, l);
}
