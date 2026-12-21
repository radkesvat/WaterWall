#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamPause(t, l);
}
