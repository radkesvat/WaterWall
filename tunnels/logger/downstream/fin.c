#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tunnelPrevDownstreamFinish(t, l);
}
