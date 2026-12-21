#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *domainresolverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(domainresolver_tstate_t), sizeof(domainresolver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &domainresolverTunnelUpstreamInit;
    t->fnFinishU  = &domainresolverTunnelUpstreamFinish;
    t->fnPayloadU = &domainresolverTunnelUpstreamPayload;
    t->fnPauseU   = &domainresolverTunnelUpstreamPause;
    t->fnResumeU  = &domainresolverTunnelUpstreamResume;

    t->fnEstD     = &domainresolverTunnelDownstreamEst;
    t->fnFinishD  = &domainresolverTunnelDownstreamFinish;
    t->fnPayloadD = &domainresolverTunnelDownstreamPayload;
    t->fnPauseD   = &domainresolverTunnelDownstreamPause;
    t->fnResumeD  = &domainresolverTunnelDownstreamResume;

    t->onChain         = &domainresolverTunnelOnChain;
    t->onIndex         = &domainresolverTunnelOnIndex;
    t->onWorkerQuiesce = &domainresolverTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &domainresolverTunnelOnWorkerStop;
    t->onDestroy       = &domainresolverTunnelDestroy;

    domainresolver_tstate_t *ts       = tunnelGetState(t);
    const cJSON             *settings = node->node_settings_json;

    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: DomainResolver->settings must be an object when provided");
        domainresolverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    getBoolFromJsonObjectOrDefault(&ts->verbose, settings, "verbose", false);
    if (! domainresolverConfigureTransport(t, settings))
    {
        domainresolverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    ts->pending_logs = memoryCalloc(getWorkersCount(), sizeof(*ts->pending_logs));
    return t;
}
