#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    preconnectserverCloseLineFromDownstream(t, l);
}
