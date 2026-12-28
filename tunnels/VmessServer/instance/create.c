#include "auth.h"
#include "internal.h"

#include "UserController/interface.h"

#include "loggers/network_logger.h"

enum
{
    kVmessServerDefaultFallbackIntentionalDelayMs       = 7,
    kVmessServerDefaultFallbackIntentionalDelayJitterMs = 1
};

static hash_t vmessserverAuthenticationClientTypeHash(void)
{
    const char *type_name = "AuthenticationClient";
    return calcHashBytes(type_name, stringLength(type_name));
}

static bool vmessserverParseAuthClientNode(vmessserver_tstate_t *ts, node_t *node, const char *auth_client_node_name)
{
    node_t *auth_client_node = nodemanagerGetConfigNodeByName(node->node_manager_config, auth_client_node_name);
    if (auth_client_node == NULL)
    {
        LOGF("VmessServer: auth-client-node-name \"%s\" was not found", auth_client_node_name);
        return false;
    }

    if (auth_client_node == node)
    {
        LOGF("VmessServer: auth-client-node-name must not point back to VmessServer itself");
        return false;
    }

    if (auth_client_node->hash_type != vmessserverAuthenticationClientTypeHash())
    {
        LOGF("VmessServer: auth-client-node-name \"%s\" must point to an AuthenticationClient node",
             auth_client_node_name);
        return false;
    }

    ts->auth_client_node = auth_client_node;
    return true;
}

static bool vmessserverParseFallbackNode(vmessserver_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *fallback_json = getJsonObjectItemByKeys(settings, "fallback-node-name", "fallback-node", "fallback");

    if (fallback_json == NULL)
    {
        ts->fallback_node = NULL;
        return true;
    }

    if (! cJSON_IsString(fallback_json) || fallback_json->valuestring == NULL || fallback_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: VmessServer->settings->fallback-node-name (string field) must be a non-empty string");
        return false;
    }

    node_t *fallback_node = nodemanagerGetConfigNodeByName(node->node_manager_config, fallback_json->valuestring);
    if (fallback_node == NULL)
    {
        LOGF("VmessServer: fallback node \"%s\" was not found", fallback_json->valuestring);
        return false;
    }

    if (fallback_node == node)
    {
        LOGF("VmessServer: fallback node must not point back to VmessServer itself");
        return false;
    }

    ts->fallback_node = fallback_node;
    return true;
}

static usercontroller_payload_mode_t vmessserverResolvePayloadMode(tunnel_t *owner, line_t *line)
{
    const vmessserver_lstate_t *ls = lineGetState(line, owner);
    return ls->line_kind == kVmessServerLineKindUdpRemote ? kUserControllerPayloadDatagram
                                                          : kUserControllerPayloadStream;
}

static bool vmessserverCreateUserControllerTunnel(tunnel_t *t, node_t *node)
{
    vmessserver_tstate_t *ts = tunnelGetState(t);

    if (! nodeConfigureChild(&ts->user_controller_node,
                             nodeUserControllerGet(),
                             node,
                             ".user-controller",
                             node->node_settings_json))
    {
        LOGF("VmessServer: failed to configure internal UserController node");
        return false;
    }

    ts->user_controller_tunnel = nodemanagerCreateTunnelInstance(&ts->user_controller_node);
    if (ts->user_controller_tunnel == NULL)
    {
        LOGF("VmessServer: failed to create internal UserController");
        return false;
    }

    usercontrollerSetPayloadModeResolver(ts->user_controller_tunnel, t, vmessserverResolvePayloadMode);
    ts->user_controller_node.instance = ts->user_controller_tunnel;
    return true;
}

static bool fieldIsUniqueAndExact(const cJSON *object, const char *key)
{
    if (! jsonObjectFieldStringsAreExact(object, key))
        return false;
    bool seen = false;
    for (const cJSON *field = object->child; field != NULL; field = field->next)
    {
        if (field->string == NULL || strcmp(field->string, key) != 0)
            continue;
        if (seen)
            return false;
        seen = true;
    }
    return true;
}

static bool vmessserverParseUuidValue(vmessserver_tstate_t *ts, const cJSON *item, const char *path,
                                      const char *username)
{
    if (! cJSON_IsString(item) || item->valuestring == NULL || item->valuestring[0] == '\0' ||
        (item->type & cJSON_StringHasEmbeddedNul) != 0)
    {
        LOGF("JSON Error: VmessServer->settings->%s must be a non-empty UUID string", path);
        return false;
    }

    vmessserver_user_t *user = &ts->users[ts->user_count];
    if (vmessNormalizeId(item->valuestring, strlen(item->valuestring), user->uuid) != kWCryptoOk)
    {
        LOGF("JSON Error: VmessServer->settings->%s must be a UUID or a UTF-8 ID of 1..30 bytes", path);
        return false;
    }

    user->username = stringDuplicate(username);
    ++ts->user_count;
    return true;
}

static bool vmessserverGetObjectUuidField(const cJSON *item, const char *path, const cJSON **uuid)
{
    const char *const keys[] = {"uuid", "id", "user-id"};
    *uuid                    = NULL;
    for (size_t i = 0; i < ARRAY_SIZE(keys); ++i)
    {
        const cJSON *field = cJSON_GetObjectItemCaseSensitive(item, keys[i]);
        if (field == NULL)
            continue;
        if (*uuid != NULL || ! fieldIsUniqueAndExact(item, keys[i]))
        {
            LOGF("JSON Error: VmessServer->settings->%s must use a single valid uuid, id or user-id field", path);
            return false;
        }
        *uuid = field;
    }
    return true;
}

static bool vmessserverParseUserEntry(vmessserver_tstate_t *ts, const cJSON *item, const char *path)
{
    if (cJSON_IsString(item))
    {
        return vmessserverParseUuidValue(ts, item, path, NULL);
    }

    if (! cJSON_IsObject(item))
    {
        LOGF("JSON Error: VmessServer->settings->%s must be a UUID string or object", path);
        return false;
    }

    const cJSON *uuid;
    if (! vmessserverGetObjectUuidField(item, path, &uuid))
        return false;
    if (uuid == NULL)
    {
        LOGF("JSON Error: VmessServer->settings->%s object must contain uuid, id, or user-id", path);
        return false;
    }

    const cJSON *username      = cJSON_GetObjectItemCaseSensitive(item, "username");
    const char  *username_text = NULL;
    if (username != NULL)
    {
        if (! cJSON_IsString(username) || username->valuestring == NULL || username->valuestring[0] == '\0')
        {
            LOGF("JSON Error: VmessServer->settings->%s->username must be a non-empty string when provided", path);
            return false;
        }
        username_text = username->valuestring;
    }

    return vmessserverParseUuidValue(ts, uuid, path, username_text);
}

static int compareUuidPointers(const void *left, const void *right)
{
    const uint8_t *const *a = left;
    const uint8_t *const *b = right;
    return memoryCompare(*a, *b, kWwUuidBytesLen);
}

static bool vmessserverUniqueUuids(const vmessserver_tstate_t *ts)
{
    if (ts->user_count == 1)
        return true;

    /* Sort a temporary index so local AuthID trials still follow configuration order. */
    const uint8_t **uuids = memoryAllocate(ts->user_count * sizeof(*uuids));
    for (uint32_t i = 0; i < ts->user_count; ++i)
        uuids[i] = ts->users[i].uuid;
    qsort(uuids, ts->user_count, sizeof(*uuids), compareUuidPointers);
    for (uint32_t i = 1; i < ts->user_count; ++i)
    {
        if (memoryEqual(uuids[i - 1], uuids[i], kWwUuidBytesLen))
        {
            memoryFree(uuids);
            LOGF("JSON Error: VmessServer->settings duplicates a configured local UUID");
            return false;
        }
    }
    memoryFree(uuids);
    return true;
}

static bool vmessserverParseUsers(vmessserver_tstate_t *ts, const cJSON *settings)
{
    const cJSON *uuid;
    if (! vmessserverGetObjectUuidField(settings, "credentials", &uuid))
        return false;

    const cJSON *uuids   = cJSON_GetObjectItemCaseSensitive(settings, "uuids");
    const cJSON *users   = cJSON_GetObjectItemCaseSensitive(settings, "users");
    const cJSON *clients = cJSON_GetObjectItemCaseSensitive(settings, "clients");
    if (users != NULL && clients != NULL)
    {
        LOGF("JSON Error: VmessServer->settings must use either users or clients, not both");
        return false;
    }

    const cJSON *arrays[] = {uuids, users != NULL ? users : clients};
    uint64_t     count    = uuid != NULL;
    for (size_t i = 0; i < ARRAY_SIZE(arrays); ++i)
    {
        const cJSON *array = arrays[i];
        if (array == NULL)
            continue;
        if (! cJSON_IsArray(array) || array->child == NULL)
        {
            LOGF("JSON Error: VmessServer->settings->%s must be a non-empty array", array->string);
            return false;
        }
        const cJSON *item;
        cJSON_ArrayForEach(item, array)
        {
            ++count;
        }
    }
    if (count == 0)
    {
        LOGF("JSON Error: VmessServer->settings requires at least one uuid, uuids, users, or clients entry");
        return false;
    }
    if (count > UINT32_MAX || count > SIZE_MAX / sizeof(*ts->users))
    {
        LOGF("VmessServer: too many configured users");
        return false;
    }

    /* On failure, cleanup owns only the successfully parsed prefix. */
    ts->users = memoryAllocate((size_t) count * sizeof(*ts->users));
    if (uuid != NULL && ! vmessserverParseUuidValue(ts, uuid, uuid->string, NULL))
        return false;
    for (size_t i = 0; i < ARRAY_SIZE(arrays); ++i)
    {
        const cJSON *array = arrays[i];
        const cJSON *item;
        uint32_t     index = 0;
        cJSON_ArrayForEach(item, array)
        {
            char path[64];
            snprintf(path, sizeof(path), "%s[%u]", array->string, (unsigned int) index++);
            if (! vmessserverParseUserEntry(ts, item, path))
                return false;
        }
    }
    assert(ts->user_count == count);
    return vmessserverUniqueUuids(ts);
}

static bool vmessserverHasLocalUserSettings(const cJSON *settings)
{
    return cJSON_GetObjectItemCaseSensitive(settings, "uuid") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "id") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "user-id") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "uuids") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "users") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "clients") != NULL;
}

static bool vmessserverParseAuthMode(vmessserver_tstate_t *ts, tunnel_t *t, node_t *node, const cJSON *settings)
{
    const cJSON *auth_node_json = cJSON_GetObjectItemCaseSensitive(settings, "auth-client-node-name");

    if (auth_node_json == NULL)
    {
        return vmessserverParseUsers(ts, settings);
    }

    if (! cJSON_IsString(auth_node_json) || auth_node_json->valuestring == NULL ||
        auth_node_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: VmessServer->settings->auth-client-node-name (string field) must be a non-empty string");
        return false;
    }

    if (vmessserverHasLocalUserSettings(settings))
    {
        LOGF("JSON Error: VmessServer auth-client mode uses the AuthenticationClient users database; remove local "
             "uuid/uuids/users/clients settings");
        return false;
    }

    if (! vmessserverParseAuthClientNode(ts, node, auth_node_json->valuestring))
    {
        return false;
    }

    return vmessserverCreateUserControllerTunnel(t, node);
}

static bool readBoolean(const cJSON *settings, const char *key, bool default_value, bool *out)
{
    *out = default_value;
    if (! fieldIsUniqueAndExact(settings, key) || jsonGetObjectBoolean(settings, key, out) == kJsonValueInvalid)
    {
        LOGF("JSON Error: VmessServer->settings->%s must be a single boolean", key);
        return false;
    }
    return true;
}

static bool readDelay(const cJSON *settings, const char *key, uint32_t default_ms, uint32_t *out)
{
    int64_t value = default_ms;
    if (! fieldIsUniqueAndExact(settings, key) ||
        jsonGetObjectIntegerInRange(settings, key, 0, INT_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("JSON Error: VmessServer->settings->%s must be a single integer in [0, %d]", key, INT_MAX);
        return false;
    }
    *out = (uint32_t) value;
    return true;
}

static bool vmessserverParseAllowedSecurity(vmessserver_tstate_t *ts, const cJSON *settings)
{
    if (! fieldIsUniqueAndExact(settings, "allowed-security"))
        return false;
    const cJSON *allowed = cJSON_GetObjectItemCaseSensitive(settings, "allowed-security");
    if (allowed == NULL)
    {
        ts->allowed_security = kVmessServerSecurityAll;
        return true;
    }
    if (! cJSON_IsArray(allowed) || allowed->child == NULL)
        return false;

    ts->allowed_security = 0;
    const cJSON *value;
    cJSON_ArrayForEach(value, allowed)
    {
        if (! cJSON_IsString(value) || value->valuestring == NULL || (value->type & cJSON_StringHasEmbeddedNul) != 0 ||
            ! configLexicalCheckEncodingQuiet(value->valuestring, strlen(value->valuestring)))
            return false;
        unsigned mode = 0;
        while (mode < kVmessServerModeCount && strcmp(value->valuestring, vmessserverModeNames[mode]) != 0)
            ++mode;
        if (mode == kVmessServerModeCount || (ts->allowed_security & (1U << mode)) != 0)
            return false;
        if ((mode == kVmessServerModeAes && ! vmessCipherAvailable(VMESS_SECURITY_AES128_GCM)) ||
            (mode == kVmessServerModeChaCha && ! vmessCipherAvailable(VMESS_SECURITY_CHACHA20_POLY1305)))
            return false;
        ts->allowed_security |= (uint8_t) (1U << mode);
    }
    return true;
}

static bool vmessserverParseProtocolOptions(vmessserver_tstate_t *ts, const cJSON *settings)
{
    fallback_replay_config_t *replay = &ts->fallback_replay_config;
    if (! readBoolean(settings, "connect", true, &ts->allow_connect) ||
        ! readBoolean(settings, "udp", true, &ts->allow_udp) ||
        ! readBoolean(settings, "verbose", false, &ts->verbose) ||
        ! readBoolean(settings, "send-termination", true, &ts->send_termination) ||
        ! readBoolean(settings, "packetaddr", true, &ts->packetaddr) ||
        ! readDelay(settings,
                    "fallback-intentional-delay-ms",
                    kVmessServerDefaultFallbackIntentionalDelayMs,
                    &replay->delay_ms) ||
        ! readDelay(settings,
                    "fallback-intentional-delay-jitter-ms",
                    kVmessServerDefaultFallbackIntentionalDelayJitterMs,
                    &replay->jitter_ms))
        return false;

    if (replay->delay_ms == 0 && replay->jitter_ms > 0)
        LOGD("VmessServer: fallback-intentional-delay-jitter-ms is ignored because fallback-intentional-delay-ms is 0");

    if (! ts->allow_connect && ! ts->allow_udp)
    {
        LOGF("JSON Error: VmessServer must enable at least one of connect/udp");
        return false;
    }

    int64_t limit = 64;
    if (! fieldIsUniqueAndExact(settings, "packetaddr-max-destinations") ||
        jsonGetObjectIntegerInRange(settings, "packetaddr-max-destinations", 1, 1024, &limit) == kJsonValueInvalid)
    {
        LOGF("JSON Error: VmessServer->settings->packetaddr-max-destinations must be a single integer in [1, 1024]");
        return false;
    }
    ts->packetaddr_max_destinations = (uint16_t) limit;

    const char *policy = "wrap";
    if (! fieldIsUniqueAndExact(settings, "encrypted-counter-policy") ||
        jsonGetObjectNonEmptyString(settings, "encrypted-counter-policy", &policy) == kJsonValueInvalid ||
        (strcmp(policy, "wrap") != 0 && strcmp(policy, "strict") != 0))
    {
        LOGF("JSON Error: VmessServer->settings->encrypted-counter-policy must be wrap or strict");
        return false;
    }
    ts->counter_policy = strcmp(policy, "strict") == 0 ? kVmessCounterStrict : kVmessCounterWrap;

    if (! vmessserverParseAllowedSecurity(ts, settings))
    {
        LOGF("JSON Error: VmessServer->settings->allowed-security requires a non-empty list of unique supported modes");
        return false;
    }
    /* Raw zero cannot represent UDP datagram boundaries. */
    if (! ts->allow_connect && (ts->allowed_security & kVmessServerSecurityUdp) == 0)
    {
        LOGF("JSON Error: VmessServer UDP-only configurations require a framed mode in allowed-security");
        return false;
    }
    return true;
}

tunnel_t *vmessserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(vmessserver_tstate_t), sizeof(vmessserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    vmessserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON          *settings = node->node_settings_json;
#define VMESS_INIT_STATS(field) atomic_init(&ts->stats.field, 0)
    VMESS_INIT_STATS(applications);
    VMESS_INIT_STATS(carriers);
    VMESS_INIT_STATS(backends);
    VMESS_INIT_STATS(tx_records);
    VMESS_INIT_STATS(rx_records);
    VMESS_INIT_STATS(tx_application_bytes);
    VMESS_INIT_STATS(rx_application_bytes);
    VMESS_INIT_STATS(tx_wire_bytes);
    VMESS_INIT_STATS(rx_wire_bytes);
    VMESS_INIT_STATS(wrap_events);
    VMESS_INIT_STATS(strict_exhaustion);
    VMESS_INIT_STATS(next_log_ms);
#undef VMESS_INIT_STATS
    for (unsigned i = 0; i < kVmessServerReasonCount; ++i)
        atomic_init(&ts->stats.reasons[i], 0);

    t->fnInitU    = &vmessserverTunnelUpstreamInit;
    t->fnFinishU  = &vmessserverTunnelUpstreamFinish;
    t->fnPayloadU = &vmessserverTunnelUpstreamPayload;
    t->onRetryDownstream = vmessserverUdpWritable;
    t->onRetryUpstream   = vmessserverFallbackTask;
    t->fnEstD     = &vmessserverTunnelDownstreamEst;
    t->fnPayloadD        = &vmessserverTunnelDownstreamPayload;

    t->payloadAdmissionD = &vmessserverResponseAdmission;

    t->onQuiesceRequest = vmessserverAuthOnQuiesceRequest;
    t->onWorkerQuiesce  = vmessserverAuthOnWorkerQuiesce;
    t->onWorkerStop     = vmessserverAuthOnWorkerStop;
    t->onPrepare        = &vmessserverTunnelOnPrepair;
    t->onProtocolProgress = vmessserverProgress;
    t->onLineCleanup    = vmessserverCleanup;
    t->onDestroy        = &vmessserverTunnelDestroy;

    if (! nodeHasNext(node))
    {
        LOGF("VmessServer: a next node is required for accepted VMESS traffic");
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: VmessServer->settings (object field) : The object was empty or invalid");
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! vmessserverParseProtocolOptions(ts, settings))
    {
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    const struct
    {
        const char *name;
        int64_t     value;
    } defaults[] = {{"handshake-timeout-ms", 10000},
                    {"auth-max-pending", 4096},
                    {"auth-pending-max-bytes", 64 * 1024 * 1024},
                    {"auth-cache-max-bytes", 64 * 1024 * 1024},
                    {"replay-max-entries", 262144}};
    size_t values[5];
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); ++i)
    {
        int64_t value = defaults[i].value;
        if (jsonGetObjectIntegerInRange(settings, defaults[i].name, 1, INT_MAX, &value) == kJsonValueInvalid)
        {
            LOGF("VmessServer: %s must be an integer in 1..INT_MAX", defaults[i].name);
            vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
            return NULL;
        }
        values[i] = (size_t) value;
    }
    ts->handshake_timeout_ms   = (uint32_t) values[0];
    ts->auth_max_pending       = values[1];
    ts->auth_pending_max_bytes = values[2];
    ts->auth_cache_max_bytes   = values[3];
    ts->replay_max_entries     = values[4];
    if (ts->replay_max_entries > SIZE_MAX / 256U)
    {
        LOGF("VmessServer: replay-max-entries exceeds host table geometry");
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! vmessserverParseAuthMode(ts, t, node, settings) || ! vmessserverParseFallbackNode(ts, node, settings))
    {
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->user_controller_tunnel != NULL || ts->fallback_node != NULL)
    {
        t->onDescribe = &vmessserverTunnelDescribe;
    }

    ts->replay         = vmessReplayCreate(ts->replay_max_entries);
    ts->owned_backends = memoryAllocateZero((size_t) getWorkersCount() * sizeof(*ts->owned_backends));
    ts->auth           = vmessserverAuthCreate(t);
    if (ts->auth == NULL)
    {
        LOGF("VmessServer: failed to initialize authentication runtime");
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    if (! vmessserverRegisterApi(t))
    {
        vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    const uint8_t encrypted              = (1U << kVmessServerModeAes) | (1U << kVmessServerModeChaCha);
    t->required_input_upstream           = ts->allowed_security & encrypted ? VMESS_MAX_BODY_WIRE_SIZE
                                           : ts->allowed_security & (1U << kVmessServerModeNone) ? UINT16_MAX
                                                                                                 : VMESS_REQUEST_WIRE_MAX;
    const bool                  stream   = ts->allow_connect;
    const bool                  datagram = ts->allow_udp && (ts->allowed_security & kVmessServerSecurityUdp) != 0;
    const enum node_layer_group logical_side =
        stream ? (datagram ? kNodeLayer4 : kNodeLayer4Stream) : kNodeLayer4Datagram;
    node->layer_group_next_node = logical_side;
    if (ts->user_controller_tunnel != NULL)
    {
        ts->user_controller_node.layer_group_prev_node = logical_side;
        ts->user_controller_node.layer_group_next_node = logical_side;
    }
    t->separate_input_lines = true;
    return t;
}
