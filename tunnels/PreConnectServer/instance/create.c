#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *preconnectserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(preconnectserver_tstate_t), sizeof(preconnectserver_lstate_t));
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

    t->onQuiesceRequest = &preconnectserverTunnelOnQuiesceRequest;
    t->onWorkerStop     = &preconnectserverTunnelOnWorkerStop;
    t->onStop           = &preconnectserverTunnelOnStop;
    t->onDestroy        = &preconnectserverTunnelDestroy;

    preconnectserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON               *settings = node->node_settings_json;
    atomic_init(&ts->stopping, false);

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

    /* Same ownership as ReverseClient's table: the sweep timer belongs to worker 0
     * and each expiry is posted to the waiting line's own worker. */
    if (UNLIKELY(! currentThreadOwnsWorker(0)))
    {
        LOGF("PreConnectServer: node creation must run on worker 0, caller worker: %d", workerWIDForLog(getWID()));
        tunnelDestroy(t);
        return NULL;
    }

    ts->waiting_lines = idleTableCreate(getWorkerLoop(0));
    return t;
}
