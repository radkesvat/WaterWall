#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *preconnectserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node,
                               sizeof(preconnectserver_tstate_t) + getWorkersCount() * sizeof(local_idle_table_t *),
                               sizeof(preconnectserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &preconnectserverTunnelUpStreamInit;
    t->fnFinU     = &preconnectserverTunnelUpStreamFinish;
    t->fnPayloadU = &preconnectserverTunnelUpStreamPayload;
    t->fnPauseU   = &preconnectserverTunnelUpStreamPause;
    t->fnResumeU  = &preconnectserverTunnelUpStreamResume;

    t->fnEstD     = &preconnectserverTunnelDownStreamEst;
    t->fnFinD     = &preconnectserverTunnelDownStreamFinish;
    t->fnPayloadD = &preconnectserverTunnelDownStreamPayload;
    t->fnPauseD   = &preconnectserverTunnelDownStreamPause;
    t->fnResumeD  = &preconnectserverTunnelDownStreamResume;

    t->onWorkerQuiesce = &preconnectserverTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &preconnectserverTunnelOnWorkerStop;
    t->onStop          = &preconnectserverTunnelOnStop;
    t->onDestroy       = &preconnectserverTunnelDestroy;

    preconnectserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON               *settings = node->node_settings_json;

    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: PreConnectServer->settings (object field) : expected an object");
        tunnelDestroy(t);
        return NULL;
    }

    int64_t timeout_ms = kPreConnectServerDefaultInitialIdleTimeout;
    if (jsonGetObjectIntegerInRange(settings, "initial-idle-timeout-ms", 1, INT32_MAX, &timeout_ms) ==
        kJsonValueInvalid)
    {
        LOGF("PreConnectServer: settings.initial-idle-timeout-ms must be an integer in range [1, %d]", INT32_MAX);
        tunnelDestroy(t);
        return NULL;
    }
    ts->initial_idle_timeout_ms = (uint32_t) timeout_ms;

    /* A worker-local expiry table is created on first waiting line. */
    return t;
}
