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
    if (jsonGetObjectIntegerInRange(settings, "minimum-unused", 1, kPreConnectClientMaxMinimumUnused, &value) ==
        kJsonValueInvalid)
    {
        LOGF("PreConnectClient: settings.minimum-unused must be an integer in range [1, %d]",
             kPreConnectClientMaxMinimumUnused);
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

static bool preconnectclientContextSelector(const cJSON *item)
{
    if (! cJSON_IsString(item) || item->valuestring == NULL)
        return false;
    const char *value = item->valuestring;
    return stringCompare(value, "src_context->address") == 0 || stringCompare(value, "src_context->port") == 0 ||
           stringCompare(value, "dest_context->address") == 0 || stringCompare(value, "dest_context->port") == 0 ||
           stringCompare(value, "line->dest_ctx->address") == 0 || stringCompare(value, "line->dest_ctx->port") == 0;
}

static bool preconnectclientDynamicEndpoint(const cJSON *settings, const cJSON *address)
{
    return preconnectclientContextSelector(address) ||
           preconnectclientContextSelector(cJSON_GetObjectItemCaseSensitive(settings, "port"));
}

static void preconnectclientTunnelOnPrepare(tunnel_t *t)
{
    /* Inspect the actual finalized upstream stream path, including inserted
     * resolvers. Stop at a carrier endpoint; packet routing beyond CTP is not
     * routing of the original application line. This rejects known unsafe
     * placements, not a proof of arbitrary downstream node compatibility. */
    for (tunnel_t *next = t->next; next != NULL; next = next->next)
    {
        node_t *node = tunnelGetNode(next);
        if (node == NULL || node->type == NULL)
            continue;
        const char  *type         = node->type;
        const cJSON *settings     = node->node_settings_json;
        bool         incompatible = stringCompare(type, "Router") == 0 || stringCompare(type, "SniffRouter") == 0 ||
                            stringCompare(type, "SoftIpLimiter") == 0 || stringCompare(type, "UserController") == 0;
        const bool ctp = stringCompare(type, "ConnectionToPackets") == 0;
        const bool tcp = stringCompare(type, "TcpConnector") == 0;
        if (ctp)
        {
            const cJSON *address = cJSON_GetObjectItemCaseSensitive(settings, "target-address");
            const cJSON *port    = cJSON_GetObjectItemCaseSensitive(settings, "port");
            incompatible =
                ! cJSON_IsString(address) || ! cJSON_IsNumber(port) || preconnectclientContextSelector(address);
        }
        else if (tcp)
        {
            const cJSON *destinations = getJsonObjectItemByKeys(settings, "addresses", "adresses", "destinations");
            if (destinations != NULL)
            {
                const cJSON *entry;
                cJSON_ArrayForEach(entry, destinations)
                {
                    if (preconnectclientDynamicEndpoint(entry, cJSON_GetObjectItemCaseSensitive(entry, "address")))
                    {
                        incompatible = true;
                        break;
                    }
                }
            }
            else
            {
                incompatible =
                    preconnectclientDynamicEndpoint(settings, cJSON_GetObjectItemCaseSensitive(settings, "address"));
            }
        }
        else if (stringCompare(type, "Socks5Client") == 0 || stringCompare(type, "TrojanClient") == 0 ||
                 stringCompare(type, "VlessClient") == 0 || stringCompare(type, "VmessClient") == 0)
        {
            incompatible = preconnectclientDynamicEndpoint(
                settings, getJsonObjectItemByKeys(settings, "target-address", "address", "target"));
        }
        if (incompatible)
        {
            LOGF("PreConnectClient: incompatible upstream node %s (%s): spares require a context-independent target",
                 node->name,
                 type);
            startupFailureRecord(1);
            return;
        }
        if (ctp || tcp)
            return;
    }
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

    t->onPrepare       = &preconnectclientTunnelOnPrepare;
    t->onStart         = &preconnectclientTunnelOnStart;
    t->onWorkerQuiesce = &preconnectclientTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &preconnectclientTunnelOnWorkerStop;
    t->onStop          = &preconnectclientTunnelOnStop;
    t->onDestroy       = &preconnectclientTunnelDestroy;

    preconnectclient_tstate_t *ts = tunnelGetState(t);

    if (! preconnectclientLoadSettings(ts, node->node_settings_json))
    {
        tunnelDestroy(t);
        return NULL;
    }

    /* Each worker lazily creates its own expiry table before opening spares. */
    return t;
}
