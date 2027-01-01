#include "structure.h"

void tcpudpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                   context;
    tcpudpconnector_tstate_t *ts = tunnelGetState(t);
    nodeDestroyChild(&ts->tcp_node);
    nodeDestroyChild(&ts->udp_node);
    nodeDestroyChildWithOwnedSettings(&ts->resolver_node);
    cJSON_Delete(ts->child_settings);
    tunnelDestroy(t);
}
