#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamPause(t, l);
}
