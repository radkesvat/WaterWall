#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *keepaliveserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(keepaliveserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->required_input_upstream = kKeepAliveFramePrefixSize;
    t->fnInitU    = &keepaliveserverTunnelUpstreamInit;
    t->onLineCleanup = keepaliveserverCleanup;
    t->fnFinishU  = &keepaliveserverTunnelUpstreamFinish;
    t->fnPayloadU    = &keepaliveserverTunnelUpstreamPayload;
    t->fnPayloadD = &keepaliveserverTunnelDownstreamPayload;

    return t;
}
