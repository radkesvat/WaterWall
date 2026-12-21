#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    templateLinestateInitialize(lineGetState(l, t));
    tunnelNextUpstreamInit(t, l);
}
