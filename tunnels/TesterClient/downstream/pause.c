#include "structure.h"

#include "loggers/network_logger.h"

void testerclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls = lineGetState(l, t);

    ls->packet_paused = true;
}
