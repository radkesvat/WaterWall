#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    tunnelPrevDownstreamPause(t, l);
}
