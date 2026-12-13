#include "structure.h"

void realityclientTunnelstateDestroy(realityclient_tstate_t *ts)
{
    if (ts->tls_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->tls_tunnel);
    }
    cJSON_Delete(ts->tls_settings);
    nodeClearChild(&ts->tls_node);
    memoryZero(ts->root_key, sizeof(ts->root_key));
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void realityclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    realityclient_tstate_t *ts = tunnelGetState(t);
    realityclientTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
