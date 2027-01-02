#include "structure.h"

void disturberTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    packettunnelVerifyStateDrained(t, kPacketLineOptional);

    tunnelDestroy(t);
}
