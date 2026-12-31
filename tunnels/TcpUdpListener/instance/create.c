#include "structure.h"

#include "loggers/network_logger.h"

static void tcpudplistenerConfigureCallbacks(tunnel_t *t)
{
    t->fnEstD     = &tcpudplistenerTunnelDownstreamEst;
    t->fnFinishD  = &tcpudplistenerTunnelDownstreamFinish;
    t->fnPayloadD = &tcpudplistenerTunnelDownstreamPayload;

    t->onDescribe = &tcpudplistenerTunnelDescribe;
    t->onDestroy  = &tcpudplistenerTunnelDestroy;
}

static bool tcpudplistenerCreateChildTunnels(tunnel_t *t, node_t *node)
{
    tcpudplistener_tstate_t *ts = tunnelGetState(t);

    if (! nodeConfigureChild(&ts->tcp_node, nodeTcpListenerGet(), node, ".tcp-listener", node->node_settings_json))
    {
        LOGF("TcpUdpListener: failed to configure internal TcpListener node");
        return false;
    }
    if (! nodeConfigureChild(&ts->udp_node, nodeUdpListenerGet(), node, ".udp-listener", node->node_settings_json))
    {
        LOGF("TcpUdpListener: failed to configure internal UdpListener node");
        return false;
    }

    ts->tcp_listener = nodemanagerCreateTunnelInstance(&ts->tcp_node);
    if (ts->tcp_listener == NULL)
    {
        LOGF("TcpUdpListener: failed to create internal TcpListener");
        return false;
    }
    ts->tcp_node.instance = ts->tcp_listener;

    ts->udp_listener = nodemanagerCreateTunnelInstance(&ts->udp_node);
    if (ts->udp_listener == NULL)
    {
        LOGF("TcpUdpListener: failed to create internal UdpListener");
        return false;
    }
    ts->udp_node.instance = ts->udp_listener;

    return true;
}

tunnel_t *tcpudplistenerTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(tcpudplistener_tstate_t), 0);
    if (! t)
    {
        return NULL;
    }

    tcpudplistenerConfigureCallbacks(t);

    if (! nodeHasNext(node))
    {
        LOGF("TcpUdpListener: a next node is required");
        tcpudplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(node->node_settings_json))
    {
        LOGF("JSON Error: TcpUdpListener->settings (object field) : The object was empty or invalid");
        tcpudplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! tcpudplistenerCreateChildTunnels(t, node))
    {
        tcpudplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
