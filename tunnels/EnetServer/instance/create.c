#include "EnetServer/structure.h"

tunnel_t *enetserverTunnelCreate(node_t *node)
{
    tunnel_t *t = enetEndpointCreate(node, kEnetServerEndpoint, &enetserverOutput);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = enetserverTunnelUpstreamInit;
    t->fnPayloadU = enetserverTunnelUpstreamPayload;
    t->fnFinishU  = enetserverTunnelUpstreamFinish;
    t->fnPayloadD = enetserverTunnelDownstreamPayload;
    t->fnFinishD  = enetserverTunnelDownstreamFinish;
    return t;
}
