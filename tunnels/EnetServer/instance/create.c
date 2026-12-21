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
    t->fnPauseU   = enetserverTunnelUpstreamPause;
    t->fnResumeU  = enetserverTunnelUpstreamResume;
    t->fnFinishU  = enetserverTunnelUpstreamFinish;
    t->fnEstD     = enetserverTunnelDownstreamEst;
    t->fnPayloadD = enetserverTunnelDownstreamPayload;
    t->fnPauseD   = enetserverTunnelDownstreamPause;
    t->fnResumeD  = enetserverTunnelDownstreamResume;
    t->fnFinishD  = enetserverTunnelDownstreamFinish;
    return t;
}
