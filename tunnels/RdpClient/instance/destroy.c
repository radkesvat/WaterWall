#include "structure.h"

void rdpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    rdpclientTunnelstateDestroy(tunnelGetState(t));
    tunnelDestroy(t);
}
