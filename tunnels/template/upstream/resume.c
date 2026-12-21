#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamResume(t, l);
}
