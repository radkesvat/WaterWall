#include "structure.h"

static void tcpudplistenerDestroyChildTunnel(tunnel_t **child_tunnel, node_t *child_node)
{
    if (*child_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(*child_tunnel);
        *child_tunnel = NULL;
    }
    child_node->instance = NULL;
}

void tcpudplistenerTunnelstateDestroy(tcpudplistener_tstate_t *ts)
{
    tcpudplistenerDestroyChildTunnel(&ts->tcp_listener, &ts->tcp_node);
    tcpudplistenerDestroyChildTunnel(&ts->udp_listener, &ts->udp_node);

    nodeClearChild(&ts->tcp_node);
    nodeClearChild(&ts->udp_node);
}

void tcpudplistenerTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                  context;
    tcpudplistener_tstate_t *ts = tunnelGetState(t);
    tcpudplistenerTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
