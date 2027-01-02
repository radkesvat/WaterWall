#include "structure.h"

void testerclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                context;
    testerclient_tstate_t *ts = tunnelGetState(t);
    if (ts->packet_mode)
        packettunnelVerifyStateDrained(t, kPacketLineRequired);

    addresscontextReset(&ts->initial_dest_context);
    packetAffinityDestroy(ts->downstream_affinity);
    tunnelDestroy(t);
}
