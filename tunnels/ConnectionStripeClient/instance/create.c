#include "ConnectionStripeClient/structure.h"

tunnel_t *connectionstripeclientTunnelCreate(node_t *node)
{
    tunnel_t *t = connectionstripeCreate(node, kStripeClientEndpoint, &connectionstripeclientOutput);
    if (! t)
        return NULL;

    t->fnInitU    = connectionstripeclientTunnelUpstreamInit;
    t->fnPayloadU = connectionstripeclientTunnelUpstreamPayload;
    t->fnPayloadD = connectionstripeclientTunnelDownstreamPayload;
    t->fnFinishU  = connectionstripeclientTunnelUpstreamFinish;
    t->fnFinishD  = connectionstripeclientTunnelDownstreamFinish;
    t->fnEstD     = connectionstripeclientTunnelDownstreamEst;
    t->startup.provides = kStartupPayload; // Each member sends JOIN without waiting for Est.
    return t;
}
