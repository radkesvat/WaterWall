#include "structure.h"

void ctpTunnelOnPrepare(tunnel_t *t)
{
    // Admission may close again before a worker delivers its queued Init.
    ctp_tstate_t *ts = tunnelGetState(t);
    discard       packettunnelQueueInit(t, &ts->accepting);
}
