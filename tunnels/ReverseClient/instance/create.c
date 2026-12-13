#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *reverseclientTunnelCreate(node_t *node)
{
    const int wc = getWorkersCount();
    tunnel_t *t  = tunnelCreate(node,
                               sizeof(reverseclient_tstate_t) + (wc * sizeof(reverseclient_worker_state_t)),
                               sizeof(reverseclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &reverseclientTunnelUpStreamInit;
    t->fnEstU     = &reverseclientTunnelUpStreamEst;
    t->fnFinU     = &reverseclientTunnelUpStreamFinish;
    t->fnPayloadU = &reverseclientTunnelUpStreamPayload;
    t->fnPauseU   = &reverseclientTunnelUpStreamPause;
    t->fnResumeU  = &reverseclientTunnelUpStreamResume;

    t->fnEstD     = &reverseclientTunnelDownStreamEst;
    t->fnFinD     = &reverseclientTunnelDownStreamFinish;
    t->fnPayloadD = &reverseclientTunnelDownStreamPayload;
    t->fnPauseD   = &reverseclientTunnelDownStreamPause;
    t->fnResumeD  = &reverseclientTunnelDownStreamResume;

    t->onStart         = &reverseclientTunnelOnStart;
    t->onWorkerQuiesce = &reverseclientTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &reverseclientTunnelOnWorkerStop;
    t->onStop          = &reverseclientTunnelOnStop;
    t->onDestroy       = &reverseclientTunnelDestroy;

    const cJSON            *settings = node->node_settings_json;
    reverseclient_tstate_t *ts       = tunnelGetState(t);
    atomic_init(&ts->active_pairs, 0);

    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: ReverseClient->settings (object field) : expected an object");
        goto fail;
    }

    int64_t minimum_unused = kReverseClientDefaultMinimumUnused;
    if (jsonGetObjectIntegerInRange(settings, "minimum-unused", 1, INT32_MAX, &minimum_unused) == kJsonValueInvalid)
    {
        LOGF("ReverseClient: minimum-unused must be an integer in [1, %d]", INT32_MAX);
        goto fail;
    }
    ts->minimum_unused = (uint32_t) minimum_unused;

    int64_t unused_timeout_ms = kReverseClientDefaultUnusedTimeoutMs;
    if (jsonGetObjectIntegerInRange(settings, "unused-timeout-ms", 1, INT32_MAX, &unused_timeout_ms) ==
        kJsonValueInvalid)
    {
        LOGF("ReverseClient: unused-timeout-ms must be an integer in [1, %d]", INT32_MAX);
        goto fail;
    }
    ts->unused_timeout_ms = (uint32_t) unused_timeout_ms;

    if (! reverseclientHandshakeBuildFromSettings(
            settings, "ReverseClient", &ts->handshake_bytes, &ts->handshake_length))
    {
        goto fail;
    }

    return t;

fail:
    tunnelDestroy(t);
    return NULL;
}
