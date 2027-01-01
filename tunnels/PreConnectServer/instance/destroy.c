#include "structure.h"

void preconnectserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    preconnectserverTunnelOnStop(t);
    tunnelDestroy(t);
}
