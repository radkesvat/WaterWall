#include "structure.h"

#include "loggers/network_logger.h"

void headerserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    headerserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
