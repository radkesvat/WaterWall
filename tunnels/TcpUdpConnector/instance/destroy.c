#include "structure.h"

static void tcpudpconnectorDestroyChildTunnel(tunnel_t **child_tunnel, node_t *child_node)
{
    if (*child_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(*child_tunnel);
        *child_tunnel = NULL;
    }
    child_node->instance = NULL;
}

void tcpudpconnectorTunnelstateDestroy(tcpudpconnector_tstate_t *ts)
{
    tcpudpconnectorDestroyChildTunnel(&ts->tcp_connector, &ts->tcp_node);
    tcpudpconnectorDestroyChildTunnel(&ts->udp_connector, &ts->udp_node);

    nodeClearChild(&ts->tcp_node);
    nodeClearChild(&ts->udp_node);
    tcpudpconnectorDestroyChildTunnel(&ts->resolver, &ts->resolver_node);
    nodeClearChild(&ts->resolver_node);
    cJSON_Delete(ts->child_settings);
    cJSON_Delete(ts->resolver_settings);
    dnsPolicyDestroy(&ts->dns_policy);
}

void tcpudpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                   context;
    tcpudpconnector_tstate_t *ts = tunnelGetState(t);
    tcpudpconnectorTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
