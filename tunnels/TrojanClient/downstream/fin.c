#include "internal.h"

#include "loggers/network_logger.h"

void trojanclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    trojanclientCloseLine(t, l, kTrojanClientCloseFromNext);
}
