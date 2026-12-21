#include "internal.h"

#include "loggers/network_logger.h"

void vlessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    vlessclientCloseLine(t, l, kVlessClientCloseFromNext);
}
