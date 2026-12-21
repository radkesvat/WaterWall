#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamFinish(t, l);
}
