#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *templateTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(template_tstate_t), sizeof(template_lstate_t));
    if (! t)
    {
        return NULL;
    }

    /* This Layer 4 example lists the supported callbacks. A production
     * relay can inherit unchanged Payload, Est, Pause and Resume handlers. */
    t->fnInitU    = &templateTunnelUpstreamInit;
    t->fnFinishU  = &templateTunnelUpstreamFinish;
    t->fnPayloadU = &templateTunnelUpstreamPayload;
    t->fnPauseU   = &templateTunnelUpstreamPause;
    t->fnResumeU  = &templateTunnelUpstreamResume;

    t->fnEstD     = &templateTunnelDownstreamEst;
    t->fnFinishD  = &templateTunnelDownstreamFinish;
    t->fnPayloadD = &templateTunnelDownstreamPayload;
    t->fnPauseD   = &templateTunnelDownstreamPause;
    t->fnResumeD  = &templateTunnelDownstreamResume;

    t->onPrepare = &templateTunnelOnPrepair;
    t->onStart   = &templateTunnelOnStart;
    t->onStop    = &templateTunnelOnStop;
    t->onDestroy = &templateTunnelDestroy;

    return t;
}
