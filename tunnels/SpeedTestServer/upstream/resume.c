#include "structure.h"

#include "loggers/network_logger.h"

void speedtestserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    ls->send_paused = false;
    discard speedtestserverScheduleSend(t, l, ls);
}

