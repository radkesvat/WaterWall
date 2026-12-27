#include "DomainResolver/interface.h"
#include "internal.h"
#include "loggers/network_logger.h"

/* Pausing transport reads before CONNECT succeeds would also stop the
 * reply that opens the upload gate. This hold controls downloads only. */
static void pauseReads(tunnel_t *t, line_t *l)
{
    hpc_lstate_t       *ls = lineGetState(l, t);
    const hpc_tstate_t *ts = tunnelGetState(t);
    if (ts->connect && ! ls->accepted)
        ls->read_paused = true;
    else
        tunnelNextUpstreamPause(t, l);
}

static void resumeReads(tunnel_t *t, line_t *l)
{
    hpc_lstate_t       *ls = lineGetState(l, t);
    const hpc_tstate_t *ts = tunnelGetState(t);
    if (ts->connect && ! ls->accepted)
        ls->read_paused = false;
    else
        tunnelNextUpstreamResume(t, l);
}

tunnel_t *httpproxyclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(hpc_tstate_t), sizeof(hpc_lstate_t));
    if (! t)
        return NULL;
    hpc_tstate_t *ts   = tunnelGetState(t);
    t->fnInitU         = httpproxyclientTunnelUpstreamInit;
    t->fnPayloadU      = httpproxyclientTunnelUpstreamPayload;
    t->fnFinishU       = httpproxyclientTunnelUpstreamFinish;
    t->fnPauseU        = pauseReads;
    t->fnResumeU       = resumeReads;
    t->fnPayloadD      = httpproxyclientTunnelDownstreamPayload;
    t->fnFinishD       = httpproxyclientTunnelDownstreamFinish;
    t->fnPauseD        = httpproxyclientTunnelDownstreamPause;
    t->fnResumeD       = httpproxyclientTunnelDownstreamResume;
    t->onDestroy       = httpproxyclientTunnelDestroy;
    t->onLineCleanup   = hpcDestroyState;
    t->onWorkerQuiesce = httpproxyclientTunnelOnWorkerQuiesce;
    if (! hpcParseSettings(ts, node))
    {
        LOGF("HttpProxyClient: invalid settings or missing next node");
        httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    ts->worker_count = getWorkersCount();
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers) * ts->worker_count);
    if (ts->resolve_domains)
    {
        ts->domain_resolver_settings = dnsPolicyCreateResolverSettings(&ts->dns_policy);
        if (! nodeConfigureChild(&ts->domain_resolver_node,
                                 nodeDomainResolverGet(),
                                 node,
                                 ".domain-resolver",
                                 kNodeChildLinkNone,
                                 ts->domain_resolver_settings))
            goto failed;
        ts->domain_resolver_tunnel = nodemanagerCreateTunnelInstance(&ts->domain_resolver_node);
        if (! ts->domain_resolver_tunnel)
            goto failed;
        ts->domain_resolver_node.instance = ts->domain_resolver_tunnel;
        domainresolverTunnelUseLineStrategy(ts->domain_resolver_tunnel, true);
        domainresolverTunnelSetPrepareHook(ts->domain_resolver_tunnel, t, 0, hpcDomainResolverPrepare, NULL);
        t->onChain = httpproxyclientTunnelOnChain;
    }
    return t;
failed:
    LOGF("HttpProxyClient: failed to construct internal DomainResolver");
    httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
