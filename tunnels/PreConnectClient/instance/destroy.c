#include "structure.h"

void preconnectclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    preconnectclientTunnelOnStop(t);
    tunnelDestroy(t);
}
