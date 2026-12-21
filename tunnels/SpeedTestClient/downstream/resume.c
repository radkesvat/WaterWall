#include "structure.h"

#include "loggers/network_logger.h"

void speedtestclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    speedtestclient_lstate_t *ls = lineGetState(l, t);

    ls->send_paused = false;
    discard speedtestclientScheduleSend(t, l, ls);
}

