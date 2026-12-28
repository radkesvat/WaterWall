#include "DomainResolver/interface.h"
#include "internal.h"
#include "loggers/network_logger.h"

tunnel_t *httpproxyclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(hpc_tstate_t), sizeof(hpc_lstate_t));
    if (! t)
        return NULL;
    hpc_tstate_t *ts   = tunnelGetState(t);
    t->fnInitU         = httpproxyclientTunnelUpstreamInit;
    t->fnPayloadU      = httpproxyclientTunnelUpstreamPayload;
    t->fnFinishU       = httpproxyclientTunnelUpstreamFinish;
    t->fnPayloadD      = httpproxyclientTunnelDownstreamPayload;
    t->fnFinishD       = httpproxyclientTunnelDownstreamFinish;
    t->onDestroy       = httpproxyclientTunnelDestroy;
    t->onLineCleanup   = hpcDestroyState;
    t->onRetryUpstream    = hpcRetryUpload;
    t->onRetryDownstream  = hpcRetryResponse;
    t->onProtocolProgress = hpcDrainTurn;
    t->onWorkerQuiesce = httpproxyclientTunnelOnWorkerQuiesce;
    if (! hpcParseSettings(ts, node))
    {
        LOGF("HttpProxyClient: invalid settings or missing next node");
        httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    t->required_input_downstream = ts->connect ? ts->max_header : max(ts->max_header, kHpsTrailerLimit);
    ts->worker_count = getWorkersCount();
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers) * ts->worker_count);
    if (ts->resolve_domains)
    {
        ts->domain_resolver_settings = dnsPolicyCreateResolverSettings(&ts->dns_policy);
        if (! nodeConfigureChild(&ts->domain_resolver_node,
                                 nodeDomainResolverGet(),
                                 node,
                                 ".domain-resolver",
                                 ts->domain_resolver_settings))
            goto failed;
        ts->domain_resolver_tunnel = nodemanagerCreateTunnelInstance(&ts->domain_resolver_node);
        if (! ts->domain_resolver_tunnel)
            goto failed;
        ts->domain_resolver_node.instance = ts->domain_resolver_tunnel;
        domainresolverTunnelUseLineStrategy(ts->domain_resolver_tunnel, true);
        domainresolverTunnelSetPrepareHook(ts->domain_resolver_tunnel, t, 0, hpcDomainResolverPrepare, NULL);
        t->onDescribe = httpproxyclientTunnelDescribe;
    }
    return t;
failed:
    LOGF("HttpProxyClient: failed to construct internal DomainResolver");
    httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
