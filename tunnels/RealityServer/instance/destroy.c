#include "structure.h"

void realityserverTunnelstateDestroy(realityserver_tstate_t *ts)
{
    memoryZero(ts->root_key, sizeof(ts->root_key));
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void realityserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserverTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
