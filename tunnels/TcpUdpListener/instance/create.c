#include "structure.h"

#include "loggers/network_logger.h"

static bool tcpudplistenerCreateChildTunnels(tunnel_t *t, node_t *node)
{
    tcpudplistener_tstate_t *ts = tunnelGetState(t);

    nodeConfigureChild(&ts->tcp_node, nodeTcpListenerGet(), node, ".tcp-listener", node->node_settings_json);
    if (! nodemanagerCreateTunnelInstance(&ts->tcp_node))
    {
        LOGF("TcpUdpListener: failed to create internal TcpListener");
        return false;
    }

    nodeConfigureChild(&ts->udp_node, nodeUdpListenerGet(), node, ".udp-listener", node->node_settings_json);
    if (! nodemanagerCreateTunnelInstance(&ts->udp_node))
    {
        LOGF("TcpUdpListener: failed to create internal UdpListener");
        return false;
    }

    return true;
}

tunnel_t *tcpudplistenerTunnelCreate(node_t *node)
{
    if (! nodeHasNext(node))
    {
        LOGF("TcpUdpListener: a next node is required");
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(node->node_settings_json))
    {
        LOGF("JSON Error: TcpUdpListener->settings (object field) : The object was empty or invalid");
        return NULL;
    }

    tunnel_t *t = tunnelCreate(node, kTunnelStateSize, kLineStateSize);
    if (! t)
        return NULL;

    t->fnEstD     = tcpudplistenerTunnelDownstreamEst;
    t->fnFinishD  = tcpudplistenerTunnelDownstreamFinish;
    t->fnPayloadD = tcpudplistenerTunnelDownstreamPayload;
    t->onDescribe = tcpudplistenerTunnelDescribe;
    t->onDestroy  = tcpudplistenerTunnelDestroy;

    if (! tcpudplistenerCreateChildTunnels(t, node))
    {
        tcpudplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
