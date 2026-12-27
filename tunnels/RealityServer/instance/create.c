#include "structure.h"

#include "loggers/network_logger.h"

static void configureTunnelCallbacks(tunnel_t *t)
{
    t->fnInitU    = &realityserverTunnelUpstreamInit;
    t->fnFinishU  = &realityserverTunnelUpstreamFinish;
    t->fnPayloadU = &realityserverTunnelUpstreamPayload;
    t->fnPauseU   = &realityserverTunnelUpstreamPause;
    t->fnResumeU  = &realityserverTunnelUpstreamResume;
    t->fnEstD     = &realityserverTunnelDownstreamEst;
    t->fnFinishD  = &realityserverTunnelDownstreamFinish;
    t->fnPayloadD = &realityserverTunnelDownstreamPayload;
    t->fnPauseD   = &realityserverTunnelDownstreamPause;
    t->fnResumeD  = &realityserverTunnelDownstreamResume;

    t->onWorkerQuiesce = &realityserverTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &realityserverTunnelOnWorkerStop;
    t->onDescribe      = &realityserverTunnelDescribe;
    t->onLineCleanup   = realityserverCleanup;
    t->onDestroy = &realityserverTunnelDestroy;
}

static bool parseTls12GcmNoncePolicy(const cJSON *settings, uint8_t *policy)
{
    const char *name = "auto";
    if (jsonGetObjectNonEmptyString(settings, "tls12-gcm-server-nonce-policy", &name) == kJsonValueInvalid)
    {
        LOGF("RealityServer: 'tls12-gcm-server-nonce-policy' must be a non-empty string: auto, sequence, counter, or "
             "random");
        return false;
    }

    if (stricmp(name, "auto") == 0)
    {
        *policy = kRealityServerGcmNoncePolicyAuto;
        return true;
    }
    if (stricmp(name, "sequence") == 0)
    {
        *policy = kRealityServerGcmNoncePolicySequence;
        return true;
    }
    if (stricmp(name, "counter") == 0)
    {
        *policy = kRealityServerGcmNoncePolicyCounter;
        return true;
    }
    if (stricmp(name, "random") == 0)
    {
        *policy = kRealityServerGcmNoncePolicyRandom;
        return true;
    }

    LOGF("RealityServer: 'tls12-gcm-server-nonce-policy' must be auto, sequence, counter, or random");
    return false;
}

static bool realityserverTunnelstateInitialize(realityserver_tstate_t *ts, node_t *node)
{
    const cJSON *settings = node->node_settings_json;

    if (node->hash_next == 0)
    {
        LOGF("RealityServer: a next node is required for authorized traffic");
        return false;
    }

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("RealityServer: 'settings' object is empty or invalid");
        return false;
    }

    if (! parseTls12GcmNoncePolicy(settings, &ts->tls12_gcm_server_nonce_policy))
        return false;

    const char *destination_name = NULL;
    if (jsonGetObjectNonEmptyString(settings, "destination", &destination_name) != kJsonValuePresent)
    {
        LOGF("RealityServer: 'destination' must name the visitor target node");
        return false;
    }

    ts->destination_node = nodemanagerGetConfigNodeByName(node->node_manager_config, destination_name);
    if (ts->destination_node == NULL)
    {
        LOGF("RealityServer: destination node \"%s\" was not found", destination_name);
        return false;
    }

    const char  *sniffing_name = "sniffing-attempts";
    const cJSON *sniffing_item = cJSON_GetObjectItemCaseSensitive(settings, sniffing_name);
    if (sniffing_item == NULL)
    {
        sniffing_name = "sniffing-counter";
        sniffing_item = cJSON_GetObjectItemCaseSensitive(settings, sniffing_name);
    }
    if (! realityV2ReadCount(sniffing_item, kRealityServerDefaultSniffingAttempts, 1, 1024, &ts->max_sniffing_attempts))
    {
        LOGF("RealityServer: '%s' must be an integer in range [1, 1024]", sniffing_name);
        return false;
    }

    return realityV2Configure(settings, "RealityServer", &ts->algorithm, ts->root_key);
}

tunnel_t *realityserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(realityserver_tstate_t), sizeof(realityserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    configureTunnelCallbacks(t);

    realityserver_tstate_t *ts = tunnelGetState(t);
    if (! realityserverTunnelstateInitialize(ts, node))
    {
        realityserverTunnelstateDestroy(ts);
        tunnelDestroy(t);
        return NULL;
    }

    ts->workers_count = getWorkersCount();
    ts->workers       = memoryAllocateZero(sizeof(*ts->workers) * ts->workers_count);
    return t;
}
