#include "EnetClient/structure.h"

tunnel_t *enetclientTunnelCreate(node_t *node)
{
    tunnel_t *t = enetEndpointCreate(node, kEnetClientEndpoint, &enetclientOutput);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = enetclientTunnelUpstreamInit;
    t->fnPayloadU = enetclientTunnelUpstreamPayload;
    t->fnFinishU  = enetclientTunnelUpstreamFinish;
    t->fnEstD     = enetclientTunnelDownstreamEst;
    t->fnPayloadD = enetclientTunnelDownstreamPayload;
    t->fnFinishD  = enetclientTunnelDownstreamFinish;
    return t;
}
