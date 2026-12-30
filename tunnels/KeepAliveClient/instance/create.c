#include "structure.h"

#include "loggers/network_logger.h"

static bool keepaliveclientLoadSettings(keepaliveclient_tstate_t *ts, const cJSON *settings)
{
    int64_t ping_interval_ms = kKeepAliveDefaultPingMs;
    int64_t tolerance_ms     = kKeepAliveDefaultToleranceMs;

    ts->sensitive_mode = false;
    if (jsonGetObjectBoolean(settings, "sensitive-mode", &ts->sensitive_mode) == kJsonValueInvalid)
    {
        LOGF("JSON Error: KeepAliveClient->settings->sensitive-mode (boolean field) : expected true or false");
        return false;
    }
    if (jsonGetObjectIntegerInRange(settings, "tolerance-ms", 1, INT_MAX, &tolerance_ms) == kJsonValueInvalid)
    {
        LOGF("JSON Error: KeepAliveClient->settings->tolerance-ms (int field) : expected an integer in 1..INT_MAX");
        return false;
    }

    if (jsonGetObjectIntegerInRange(settings, "ping-interval", 1, INT_MAX, &ping_interval_ms) == kJsonValueInvalid)
    {
        LOGF("JSON Error: KeepAliveClient->settings->ping-interval (int field) : expected an integer in 1..INT_MAX");
        return false;
    }

    ts->ping_interval_ms = (uint32_t) ping_interval_ms;
    ts->tolerance_ms     = (uint32_t) tolerance_ms;
    return true;
}

tunnel_t *keepaliveclientTunnelCreate(node_t *node)
{
    /* The 8-bit worker count bounds this fixed state array on every target. */
    const size_t worker_bytes = (size_t) getWorkersCount() * sizeof(keepaliveclient_worker_state_t);

    tunnel_t *t = tunnelCreate(node, sizeof(keepaliveclient_tstate_t) + worker_bytes, sizeof(keepaliveclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    keepaliveclient_tstate_t *ts = tunnelGetState(t);

    t->required_input_downstream = kKeepAliveFramePrefixSize;
    t->fnInitU    = &keepaliveclientTunnelUpstreamInit;
    t->onLineCleanup = keepaliveclientCleanup;
    t->fnPayloadU = &keepaliveclientTunnelUpstreamPayload;
    t->fnFinishD  = &keepaliveclientTunnelDownstreamFinish;
    t->fnPayloadD = &keepaliveclientTunnelDownstreamPayload;
    t->fnEstD     = &keepaliveclientTunnelDownstreamEst;

    t->onWorkerQuiesce = &keepaliveclientTunnelOnWorkerQuiesce;
    t->onDestroy       = &keepaliveclientTunnelDestroy;

    if (! keepaliveclientLoadSettings(ts, node->node_settings_json))
    {
        keepaliveclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
