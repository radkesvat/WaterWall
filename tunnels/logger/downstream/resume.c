#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    tunnelPrevDownstreamResume(t, l);
}
