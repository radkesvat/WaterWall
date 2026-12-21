#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamResume(t, l);
}
