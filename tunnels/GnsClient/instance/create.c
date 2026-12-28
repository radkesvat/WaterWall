#include "GnsClient/structure.h"

tunnel_t *gnsclientTunnelCreate(node_t *node)
{
    tunnel_t *t = gnsEndpointCreate(node, kGnsClientEndpoint, &gnsclientOutput);
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = gnsclientTunnelUpstreamInit;
    t->fnPayloadU = gnsclientTunnelUpstreamPayload;
    t->fnFinishU  = gnsclientTunnelUpstreamFinish;
    t->fnEstD     = gnsclientTunnelDownstreamEst;
    t->fnPayloadD = gnsclientTunnelDownstreamPayload;
    t->fnFinishD  = gnsclientTunnelDownstreamFinish;
    return t;
}
