#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    preconnectserverCloseLineFromUpstream(t, l);
}
