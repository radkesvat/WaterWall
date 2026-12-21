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
    t->fnPauseU   = gnsclientTunnelUpstreamPause;
    t->fnResumeU  = gnsclientTunnelUpstreamResume;
    t->fnFinishU  = gnsclientTunnelUpstreamFinish;
    t->fnEstD     = gnsclientTunnelDownstreamEst;
    t->fnPayloadD = gnsclientTunnelDownstreamPayload;
    t->fnPauseD   = gnsclientTunnelDownstreamPause;
    t->fnResumeD  = gnsclientTunnelDownstreamResume;
    t->fnFinishD  = gnsclientTunnelDownstreamFinish;
    return t;
}
