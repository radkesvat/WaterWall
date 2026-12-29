#include "APIServer/structure.h"
#include "loggers/network_logger.h"

tunnel_t *apiserverTunnelCreate(node_t *node)
{
    /* The gateway's own name identifies authenticated actors in node audit logs. */
    if (node->name == NULL || node->name[0] == '\0' || strlen(node->name) > 256 ||
        ! configLexicalCheckEncoding(node->name, strlen(node->name)))
    {
        LOGE("APIServer: gateway name must contain 1..256 UTF-8 bytes");
        return NULL;
    }
    tunnel_t *t = tunnelCreate(node, sizeof(apiserver_tstate_t), sizeof(apiserver_lstate_t));
    if (! t)
        return NULL;
    t->fnInitU             = apiserverUpstreamInit;
    t->fnFinishU           = apiserverUpstreamFinish;
    t->onLineCleanup       = apiserverCleanup;
    t->fnPayloadU          = apiserverUpstreamPayload;
    t->onRetryDownstream   = apiserverProgress;
    t->onProtocolProgress  = apiserverProgress;
    t->onPrepare           = apiserverOnPrepare;
    t->onQuiesceRequest    = apiserverOnQuiesceRequest;
    t->onWorkerQuiesce     = apiserverOnWorkerQuiesce;
    t->onDestroy           = apiserverDestroy;
    apiserver_tstate_t *ts = tunnelGetState(t);
    atomic_init(&ts->session_count, 0);
    atomic_init(&ts->serial, 0);
    atomic_init(&ts->stopping, false);
    if (! apiserverLoadSettings(ts, node->node_settings_json))
    {
        LOGE("APIServer: invalid clients, allowlist, or limit geometry");
        apiserverDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    t->required_input_upstream = ts->limits.max_request_envelope;
    ts->domain = nodeApiDomainCreate(ts->limits.max_memory, ts->limits.max_jobs, apiserverComplete, t);
    if (! ts->domain)
    {
        apiserverDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    ts->unauthenticated_domain = nodeApiDomainCreate(ts->limits.max_unauthenticated_memory, 1, apiserverComplete, t);
    if (! ts->unauthenticated_domain)
    {
        apiserverDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    ts->sessions = memoryAllocateZero(getWorkersCount() * sizeof(*ts->sessions));
    nodeApiRequireEnabled();
    return t;
}
