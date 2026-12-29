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
    if (! hpcParseSettings(ts, node))
    {
        LOGF("HttpProxyClient: invalid settings or missing next node");
        httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    t->required_input_downstream = ts->connect ? ts->max_header : max(ts->max_header, kHpsTrailerLimit);
    if (ts->dns_policy.resolve)
    {
        if (! domainresolverCreateChild(&ts->domain_resolver, node, &ts->dns_policy))
        {
            httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
            return NULL;
        }
        domainresolverTunnelUseLineStrategy(ts->domain_resolver.instance, true);
        domainresolverTunnelSetPrepareHook(ts->domain_resolver.instance, t, 0, hpcDomainResolverPrepare, NULL);
        t->onDescribe = httpproxyclientTunnelDescribe;
    }
    return t;
}
