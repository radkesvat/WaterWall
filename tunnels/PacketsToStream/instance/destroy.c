#include "structure.h"

void packetstostreamTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    packettunnelVerifyStateDrained(t, kPacketLineRequired);

    packetstostream_tstate_t *ts = tunnelGetState(t);
    memoryFree(ts->worker_timers);
    memoryFree(ts->worker_timeout_timers);
    tunnelDestroy(t);
}
