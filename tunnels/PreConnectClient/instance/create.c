#include "structure.h"

#include "loggers/network_logger.h"

static bool preconnectclientLoadSettings(preconnectclient_tstate_t *ts, const cJSON *settings)
{
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: PreConnectClient->settings (object field) : expected an object");
        return false;
    }

    int64_t value = kPreConnectClientDefaultMinimumUnused;
    if (jsonGetObjectIntegerInRange(settings, "minimum-unused", 1, INT32_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("PreConnectClient: settings.minimum-unused must be an integer in range [1, %d]", INT32_MAX);
        return false;
    }
    ts->minimum_unused = (uint32_t) value;

    value = kPreConnectClientDefaultUnusedTimeout;
    if (jsonGetObjectIntegerInRange(settings, "unused-timeout-ms", 1, INT32_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("PreConnectClient: settings.unused-timeout-ms must be an integer in range [1, %d]", INT32_MAX);
        return false;
    }
    ts->unused_timeout_ms = (uint32_t) value;
    return true;
}

tunnel_t *preconnectclientTunnelCreate(node_t *node)
{
    const int wc = getWorkersCount();
    tunnel_t *t  = tunnelCreate(node,
                               sizeof(preconnectclient_tstate_t) + (wc * sizeof(preconnectclient_thread_box_t)),
                               sizeof(preconnectclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &preconnectclientTunnelUpStreamInit;
    t->fnFinU     = &preconnectclientTunnelUpStreamFinish;
    t->fnPayloadU = &preconnectclientTunnelUpStreamPayload;
    t->fnPauseU   = &preconnectclientTunnelUpStreamPause;
    t->fnResumeU  = &preconnectclientTunnelUpStreamResume;

    t->fnEstD     = &preconnectclientTunnelDownStreamEst;
    t->fnFinD     = &preconnectclientTunnelDownStreamFinish;
    t->fnPayloadD = &preconnectclientTunnelDownStreamPayload;
    t->fnPauseD   = &preconnectclientTunnelDownStreamPause;
    t->fnResumeD  = &preconnectclientTunnelDownStreamResume;

    t->onStart          = &preconnectclientTunnelOnStart;
    t->onQuiesceRequest = &preconnectclientTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = &preconnectclientTunnelOnWorkerQuiesce;
    t->onWorkerStop     = &preconnectclientTunnelOnWorkerStop;
    t->onStop           = &preconnectclientTunnelOnStop;
    t->onDestroy        = &preconnectclientTunnelDestroy;

    preconnectclient_tstate_t *ts = tunnelGetState(t);
    atomic_init(&ts->stopping, false);

    if (! preconnectclientLoadSettings(ts, node->node_settings_json))
    {
        tunnelDestroy(t);
        return NULL;
    }

    /*
     * Like ReverseClient's starvation table: created during main-thread
     * configuration, so its sweep timer belongs to worker 0, and expirations are
     * posted to each spare's own worker.
     */
    if (UNLIKELY(! currentThreadOwnsWorker(0)))
    {
        LOGF("PreConnectClient: node creation must run on worker 0, caller worker: %d", workerWIDForLog(getWID()));
        tunnelDestroy(t);
        return NULL;
    }

    ts->unused_spares = idleTableCreate(getWorkerLoop(0));
    return t;
}
