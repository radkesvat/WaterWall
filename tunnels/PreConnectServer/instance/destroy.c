#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    preconnectserverTunnelOnStop(t, context);
    tunnelDestroy(t);
}
