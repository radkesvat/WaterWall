#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *keepaliveserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(keepaliveserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &keepaliveserverTunnelUpstreamInit;
    t->fnFinishU  = &keepaliveserverTunnelUpstreamFinish;
    t->fnPayloadU = &keepaliveserverTunnelUpstreamPayload;
    t->fnFinishD  = &keepaliveserverTunnelDownstreamFinish;
    t->fnPayloadD = &keepaliveserverTunnelDownstreamPayload;

    return t;
}
