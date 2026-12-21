#include "ConnectionStripeServer/structure.h"

tunnel_t *connectionstripeserverTunnelCreate(node_t *node)
{
    tunnel_t *t = connectionstripeCreate(node, kStripeServerEndpoint, &connectionstripeserverOutput);
    if (! t)
        return NULL;

    t->fnInitU    = connectionstripeserverTunnelUpstreamInit;
    t->fnPayloadU = connectionstripeserverTunnelUpstreamPayload;
    t->fnPayloadD = connectionstripeserverTunnelDownstreamPayload;
    t->fnFinishU  = connectionstripeserverTunnelUpstreamFinish;
    t->fnFinishD  = connectionstripeserverTunnelDownstreamFinish;
    t->fnEstD     = connectionstripeserverTunnelDownstreamEst;
    t->fnPauseU   = connectionstripeserverTunnelUpstreamPause;
    t->fnPauseD   = connectionstripeserverTunnelDownstreamPause;
    t->fnResumeU  = connectionstripeserverTunnelUpstreamResume;
    t->fnResumeD  = connectionstripeserverTunnelDownstreamResume;

    tunnel_t *wrapper = pipetunnelCreate(t);
    if (! wrapper)
        t->onDestroy(t, wwLifecycleStartupRollback());
    return wrapper;
}
