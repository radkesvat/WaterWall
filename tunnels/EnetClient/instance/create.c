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
    t->fnPauseU   = enetclientTunnelUpstreamPause;
    t->fnResumeU  = enetclientTunnelUpstreamResume;
    t->fnFinishU  = enetclientTunnelUpstreamFinish;
    t->fnEstD     = enetclientTunnelDownstreamEst;
    t->fnPayloadD = enetclientTunnelDownstreamPayload;
    t->fnPauseD   = enetclientTunnelDownstreamPause;
    t->fnResumeD  = enetclientTunnelDownstreamResume;
    t->fnFinishD  = enetclientTunnelDownstreamFinish;
    return t;
}
