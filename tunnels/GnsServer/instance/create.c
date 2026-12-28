#include "GnsServer/structure.h"

tunnel_t *gnsserverTunnelCreate(node_t *node)
{
    tunnel_t *t = gnsEndpointCreate(node, kGnsServerEndpoint, &gnsserverOutput);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = gnsserverTunnelUpstreamInit;
    t->fnPayloadU = gnsserverTunnelUpstreamPayload;
    t->fnFinishU  = gnsserverTunnelUpstreamFinish;
    t->fnEstD     = gnsserverTunnelDownstreamEst;
    t->fnPayloadD = gnsserverTunnelDownstreamPayload;
    t->fnFinishD  = gnsserverTunnelDownstreamFinish;
    return t;
}
