#include "structure.h"

void rdpserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    rdpserverTunnelstateDestroy(tunnelGetState(t));
    tunnelDestroy(t);
}
