#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *udpovertcpserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(udpovertcpserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &udpovertcpserverTunnelUpstreamInit;
    t->fnFinishU  = &udpovertcpserverTunnelUpstreamFinish;
    t->fnPayloadU = &udpovertcpserverTunnelUpstreamPayload;
    t->fnFinishD  = &udpovertcpserverTunnelDownstreamFinish;
    t->fnPayloadD = &udpovertcpserverTunnelDownstreamPayload;

    return t;
}
