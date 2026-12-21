#include "structure.h"

#include "loggers/network_logger.h"

void headerserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    headerserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
