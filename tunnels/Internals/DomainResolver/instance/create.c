#include "structure.h"

#include "loggers/network_logger.h"

bool domainresolverCreateChild(node_t *child, const node_t *owner, const dns_policy_t *policy)
{
    assert(child->type == NULL && child->instance == NULL);
    if (nodeConfigureChild(child, nodeDomainResolverGet(), owner, ".domain-resolver", NULL))
    {
        child->node_settings_json = dnsPolicyCreateResolverSettings(policy);
        child->instance           = nodemanagerCreateTunnelInstance(child);
        if (child->instance != NULL)
            return true;
    }

    LOGF("%s: failed to create internal DomainResolver", configPolicyDiagnostic(owner->type ? owner->type : "Node"));
    domainresolverDestroyChild(child);
    return false;
}

static void domainresolverLineCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    domainresolver_lstate_t *ls = lineGetState(line, t);
    if (ls->dns_transport)
        domainresolverTransportCleanup(t, line, reason);
    else
        domainresolverLinestateDestroy(t, line);
}

tunnel_t *domainresolverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(domainresolver_tstate_t), sizeof(domainresolver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onProtocolProgress = domainresolverProgress;
    t->onLineCleanup   = domainresolverLineCleanup;
    t->onRetryUpstream = domainresolverDrainPending;
    t->fnInitU         = &domainresolverTunnelUpstreamInit;
    t->fnFinishU       = &domainresolverTunnelUpstreamFinish;
    t->fnPayloadU      = &domainresolverTunnelUpstreamPayload;
    t->fnPacketPauseU  = &domainresolverTunnelUpstreamPause;
    t->fnPacketResumeU = &domainresolverTunnelUpstreamResume;

    t->fnEstD          = &domainresolverTunnelDownstreamEst;
    t->fnFinishD       = &domainresolverTunnelDownstreamFinish;
    t->fnPayloadD      = &domainresolverTunnelDownstreamPayload;
    t->fnPacketPauseD  = &domainresolverTunnelDownstreamPause;
    t->fnPacketResumeD = &domainresolverTunnelDownstreamResume;

    t->onDescribe         = domainresolverTunnelDescribe;
    t->onValidateTopology = domainresolverTunnelValidateTopology;
    t->onWorkerQuiesce    = &domainresolverTunnelOnWorkerQuiesce;
    t->onWorkerStop       = &domainresolverTunnelOnWorkerStop;
    t->onDestroy          = &domainresolverTunnelDestroy;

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

    // A Bridge can reverse Init and Est on the shared packet line.
    if (! ts->resolve)
    {
        t->fnInitD = tunnelPrevDownstreamInit;
        t->fnEstU  = tunnelNextUpstreamEst;
    }

    ts->pending_logs = memoryCalloc(getWorkersCount(), sizeof(*ts->pending_logs));
    return t;
}
