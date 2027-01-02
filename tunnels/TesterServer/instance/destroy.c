#include "structure.h"

void testerserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                context;
    testerserver_tstate_t *ts = tunnelGetState(t);
    if (ts->packet_mode)
        packettunnelVerifyStateDrained(t, kPacketLineRequired);

    packetAffinityDestroy(ts->upstream_affinity);
    tunnelDestroy(t);
}
