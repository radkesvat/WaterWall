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

static bool preconnectclientConnectorNeedsContext(const cJSON *settings)
{
    const cJSON *destinations = getJsonObjectItemByKeys(settings, "addresses", "adresses", "destinations");
    if (destinations == NULL)
        return preconnectclientDynamicEndpoint(settings, cJSON_GetObjectItemCaseSensitive(settings, "address"));

    const cJSON *entry;
    cJSON_ArrayForEach(entry, destinations)
    {
        if (preconnectclientDynamicEndpoint(entry, cJSON_GetObjectItemCaseSensitive(entry, "address")))
            return true;
    }
    return false;
}

static bool preconnectclientHeaderNeedsContext(const cJSON *settings)
{
    /* HeaderClient has already validated data. A spare has a TCP destination
     * but no ingress identity or inherited line mark. */
    const char *mode = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(settings, "data"));
    if (mode == NULL) // Constant port
        return false;
    if (stringCompare(mode, "line-mark") == 0)
        return cJSON_GetObjectItemCaseSensitive(settings, "mark") == NULL;
    return stringCompare(mode, "dest_context->protocol") != 0 && stringCompare(mode, "line->dest_ctx->protocol") != 0;
}

static void preconnectclientTunnelOnPrepare(tunnel_t *t)
{
    /* Walk the finalized stream path through inserted resolvers. Stop at the
     * carrier endpoint because packet routing beyond CTP uses a separate line. */
    for (tunnel_t *next = t->next; next != NULL; next = next->next)
    {
        node_t *node = tunnelGetNode(next);
        if (node == NULL || node->type == NULL)
            continue;

        const char  *type     = node->type;
        const cJSON *settings = node->node_settings_json;
        const bool   ctp      = stringCompare(type, "ConnectionToPackets") == 0;
        const bool   tcp      = stringCompare(type, "TcpConnector") == 0 || stringCompare(type, "TcpUdpConnector") == 0;
        bool         incompatible;
        if (ctp)
        {
            const cJSON *address = cJSON_GetObjectItemCaseSensitive(settings, "target-address");
            const cJSON *port    = cJSON_GetObjectItemCaseSensitive(settings, "port");
            incompatible =
                ! cJSON_IsString(address) || ! cJSON_IsNumber(port) || preconnectclientContextSelector(address);
        }
        else if (tcp)
        {
            /* TcpUdpConnector passes these settings to its private TCP child. */
            incompatible = preconnectclientConnectorNeedsContext(settings);
        }
        else if (stringCompare(type, "HeaderClient") == 0)
        {
            incompatible = preconnectclientHeaderNeedsContext(settings);
        }
        else if (stringCompare(type, "Socks5Client") == 0 || stringCompare(type, "TrojanClient") == 0 ||
                 stringCompare(type, "VlessClient") == 0 || stringCompare(type, "VmessClient") == 0)
        {
            incompatible = preconnectclientDynamicEndpoint(
                settings, getJsonObjectItemByKeys(settings, "target-address", "address", "target"));
        }
        else
        {
            incompatible = stringCompare(type, "Router") == 0 || stringCompare(type, "SniffRouter") == 0 ||
                           stringCompare(type, "SoftIpLimiter") == 0 || stringCompare(type, "UserController") == 0;
        }

        if (incompatible)
        {
            LOGF("PreConnectClient: incompatible upstream node %s (%s): spares require a context-independent path",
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
                               sizeof(preconnectclient_tstate_t) + (wc * sizeof(preconnectclient_worker_pool_t)),
                               sizeof(preconnectclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU       = &preconnectclientTunnelUpstreamInit;
    t->onLineCleanup = preconnectclientCleanup;
    t->fnPayloadU    = &preconnectclientTunnelUpstreamPayload;
    t->fnPauseU      = &preconnectclientTunnelUpstreamPause;
    t->fnResumeU     = &preconnectclientTunnelUpstreamResume;

    t->fnEstD     = &preconnectclientTunnelDownstreamEst;
    t->fnFinishD  = &preconnectclientTunnelDownstreamFinish;
    t->fnPayloadD = &preconnectclientTunnelDownstreamPayload;
    t->fnPauseD   = &preconnectclientTunnelDownstreamPause;
    t->fnResumeD  = &preconnectclientTunnelDownstreamResume;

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
