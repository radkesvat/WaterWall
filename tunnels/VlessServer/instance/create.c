#include "internal.h"

#include "UserController/interface.h"

#include "loggers/network_logger.h"

enum
{
    kVlessServerDefaultFallbackIntentionalDelayMs       = 7,
    kVlessServerDefaultFallbackIntentionalDelayJitterMs = 1
};

static hash_t vlessserverAuthenticationClientTypeHash(void)
{
    const char *type_name = "AuthenticationClient";
    return calcHashBytes(type_name, stringLength(type_name));
}

static bool vlessserverParseAuthClientNode(vlessserver_tstate_t *ts, node_t *node, const char *auth_client_node_name)
{
    node_t *auth_client_node = nodemanagerGetConfigNodeByName(node->node_manager_config, auth_client_node_name);
    if (auth_client_node == NULL)
    {
        LOGF("VlessServer: auth-client-node-name \"%s\" was not found", auth_client_node_name);
        return false;
    }

    if (auth_client_node == node)
    {
        LOGF("VlessServer: auth-client-node-name must not point back to VlessServer itself");
        return false;
    }

    if (auth_client_node->hash_type != vlessserverAuthenticationClientTypeHash())
    {
        LOGF("VlessServer: auth-client-node-name \"%s\" must point to an AuthenticationClient node",
             auth_client_node_name);
        return false;
    }

    ts->auth_client_node = auth_client_node;
    return true;
}

static bool vlessserverParseFallbackNode(vlessserver_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *fallback_json = getJsonObjectItemByKeys(settings, "fallback-node-name", "fallback-node", "fallback");

    if (fallback_json == NULL)
    {
        ts->fallback_node = NULL;
        return true;
    }

    if (! cJSON_IsString(fallback_json) || fallback_json->valuestring == NULL || fallback_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: VlessServer->settings->fallback-node-name (string field) must be a non-empty string");
        return false;
    }

    node_t *fallback_node = nodemanagerGetConfigNodeByName(node->node_manager_config, fallback_json->valuestring);
    if (fallback_node == NULL)
    {
        LOGF("VlessServer: fallback node \"%s\" was not found", fallback_json->valuestring);
        return false;
    }

    if (fallback_node == node)
    {
        LOGF("VlessServer: fallback node must not point back to VlessServer itself");
        return false;
    }

    ts->fallback_node = fallback_node;
    return true;
}

static usercontroller_payload_mode_t vlessserverResolvePayloadMode(tunnel_t *owner, line_t *line)
{
    const vlessserver_lstate_t *ls = lineGetState(line, owner);
    return ls->line_kind == kVlessServerLineKindUdpRemote ? kUserControllerPayloadDatagram
                                                          : kUserControllerPayloadStream;
}

static bool vlessserverCreateUserControllerTunnel(tunnel_t *t, node_t *node)
{
    vlessserver_tstate_t *ts = tunnelGetState(t);

    if (! nodeConfigureChild(&ts->user_controller_node,
                             nodeUserControllerGet(),
                             node,
                             ".user-controller",
                             kNodeChildLinkOwnerNext,
                             node->node_settings_json))
    {
        LOGF("VlessServer: failed to configure internal UserController node");
        return false;
    }

    ts->user_controller_tunnel = nodemanagerCreateTunnelInstance(&ts->user_controller_node);
    if (ts->user_controller_tunnel == NULL)
    {
        LOGF("VlessServer: failed to create internal UserController");
        return false;
    }

    usercontrollerSetPayloadModeResolver(ts->user_controller_tunnel, t, vlessserverResolvePayloadMode);
    ts->user_controller_node.instance = ts->user_controller_tunnel;
    return true;
}

static bool vlessserverParseUuidValue(vlessserver_tstate_t *ts, const cJSON *item, const char *path,
                                      const char *username)
{
    vlessserver_user_t *user = &ts->users[ts->user_count];
    if (! cJSON_IsString(item) || ! wwUuidParseString(item->valuestring, user->uuid))
    {
        LOGF("JSON Error: VlessServer->settings->%s must be an RFC4122 UUID string", path);
        return false;
    }

    user->username = stringDuplicate(username);
    ++ts->user_count;
    return true;
}

static bool vlessserverParseUserEntry(vlessserver_tstate_t *ts, const cJSON *item, const char *path)
{
    if (cJSON_IsString(item))
    {
        return vlessserverParseUuidValue(ts, item, path, NULL);
    }

    if (! cJSON_IsObject(item))
    {
        LOGF("JSON Error: VlessServer->settings->%s must be a UUID string or object", path);
        return false;
    }

    const cJSON *uuid    = cJSON_GetObjectItemCaseSensitive(item, "uuid");
    const cJSON *id      = cJSON_GetObjectItemCaseSensitive(item, "id");
    const cJSON *user_id = cJSON_GetObjectItemCaseSensitive(item, "user-id");
    if ((uuid != NULL) + (id != NULL) + (user_id != NULL) != 1)
    {
        LOGF("JSON Error: VlessServer->settings->%s object must contain exactly one of uuid, id or user-id", path);
        return false;
    }
    if (uuid == NULL)
        uuid = id != NULL ? id : user_id;

    const cJSON *username      = cJSON_GetObjectItemCaseSensitive(item, "username");
    const char  *username_text = NULL;
    if (username != NULL)
    {
        if (! cJSON_IsString(username) || username->valuestring == NULL || username->valuestring[0] == '\0')
        {
            LOGF("JSON Error: VlessServer->settings->%s->username must be a non-empty string when provided", path);
            return false;
        }
        username_text = username->valuestring;
    }

    return vlessserverParseUuidValue(ts, uuid, path, username_text);
}

static bool vlessserverParseUsers(vlessserver_tstate_t *ts, const cJSON *settings)
{
    const cJSON *uuid    = cJSON_GetObjectItemCaseSensitive(settings, "uuid");
    const cJSON *id      = cJSON_GetObjectItemCaseSensitive(settings, "id");
    const cJSON *uuids   = cJSON_GetObjectItemCaseSensitive(settings, "uuids");
    const cJSON *users   = cJSON_GetObjectItemCaseSensitive(settings, "users");
    const cJSON *clients = cJSON_GetObjectItemCaseSensitive(settings, "clients");
    if (uuid != NULL && id != NULL)
    {
        LOGF("JSON Error: VlessServer->settings must use either uuid or id, not both");
        return false;
    }
    if (users != NULL && clients != NULL)
    {
        LOGF("JSON Error: VlessServer->settings must use either users or clients, not both");
        return false;
    }
    if (uuid == NULL)
        uuid = id;

    const cJSON *arrays[] = {uuids, users != NULL ? users : clients};
    uint64_t     count    = uuid != NULL;
    for (size_t i = 0; i < ARRAY_SIZE(arrays); ++i)
    {
        const cJSON *array = arrays[i];
        if (array == NULL)
            continue;
        if (! cJSON_IsArray(array) || array->child == NULL)
        {
            LOGF("JSON Error: VlessServer->settings->%s must be a non-empty array", array->string);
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
        LOGF("JSON Error: VlessServer->settings requires at least one uuid, uuids, users, or clients entry");
        return false;
    }
    if (count > UINT32_MAX || count > SIZE_MAX / sizeof(*ts->users))
    {
        LOGF("VlessServer: too many configured users");
        return false;
    }

    /* Only the successfully initialized prefix belongs to cleanup on a parse failure. */
    ts->users = memoryAllocate((size_t) count * sizeof(*ts->users));
    if (uuid != NULL && ! vlessserverParseUuidValue(ts, uuid, uuid->string, NULL))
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
            if (! vlessserverParseUserEntry(ts, item, path))
                return false;
        }
    }

    assert(ts->user_count == count);
    if (ts->user_count == 1)
        return true;

    qsort(ts->users, ts->user_count, sizeof(*ts->users), vlessserverCompareUserUuid);
    for (uint32_t i = 1; i < ts->user_count; ++i)
    {
        if (vlessserverCompareUserUuid(&ts->users[i - 1], &ts->users[i]) == 0)
        {
            LOGF("JSON Error: VlessServer->settings duplicates a configured local UUID");
            return false;
        }
    }
    return true;
}

static bool vlessserverHasLocalUserSettings(const cJSON *settings)
{
    return cJSON_GetObjectItemCaseSensitive(settings, "uuid") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "id") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "uuids") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "users") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "clients") != NULL;
}

static bool vlessserverParseNoAuth(const cJSON *settings, bool *no_auth)
{
    const char  *key   = "no-auth";
    const cJSON *field = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (field == NULL)
    {
        *no_auth = false;
        return true;
    }

    if (! cJSON_IsBool(field) || ! jsonObjectFieldStringsAreExact(settings, key))
    {
        LOGF("JSON Error: VlessServer->settings->no-auth requires an exact key and a boolean value");
        return false;
    }
    for (const cJSON *other = field->next; other != NULL; other = other->next)
    {
        if (other->string != NULL && strcmp(other->string, key) == 0)
        {
            LOGF("JSON Error: VlessServer->settings->no-auth must appear at most once");
            return false;
        }
    }
    *no_auth = cJSON_IsTrue(field);
    return true;
}

static bool vlessserverParseAuthMode(vlessserver_tstate_t *ts, tunnel_t *t, node_t *node, const cJSON *settings)
{
    if (! vlessserverParseNoAuth(settings, &ts->no_auth))
        return false;
    const cJSON *auth_node_json = cJSON_GetObjectItemCaseSensitive(settings, "auth-client-node-name");

    if (ts->no_auth)
    {
        if (auth_node_json != NULL || vlessserverHasLocalUserSettings(settings))
        {
            LOGF("JSON Error: VlessServer->settings cannot combine no-auth=true with local users or "
                 "auth-client-node-name");
            return false;
        }
        return true;
    }

    if (auth_node_json == NULL)
    {
        return vlessserverParseUsers(ts, settings);
    }

    if (! cJSON_IsString(auth_node_json) || auth_node_json->valuestring == NULL ||
        auth_node_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: VlessServer->settings->auth-client-node-name (string field) must be a non-empty string");
        return false;
    }

    if (vlessserverHasLocalUserSettings(settings))
    {
        LOGF("JSON Error: VlessServer auth-client mode uses the AuthenticationClient users database; remove local "
             "uuid/uuids/users/clients settings");
        return false;
    }

    if (! vlessserverParseAuthClientNode(ts, node, auth_node_json->valuestring))
    {
        return false;
    }

    return vlessserverCreateUserControllerTunnel(t, node);
}

static bool readBoolean(const cJSON *settings, const char *key, bool default_value, bool *out)
{
    *out = default_value;
    if (jsonGetObjectBoolean(settings, key, out) == kJsonValueInvalid)
    {
        LOGF("JSON Error: VlessServer->settings->%s must be a boolean", key);
        return false;
    }
    return true;
}

static bool readDelay(const cJSON *settings, const char *key, uint32_t default_ms, uint32_t *out)
{
    int64_t value = default_ms;
    if (jsonGetObjectIntegerInRange(settings, key, 0, UINT32_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("JSON Error: VlessServer->settings->%s must be an integer in [0, 4294967295]", key);
        return false;
    }
    *out = (uint32_t) value;
    return true;
}

static bool vlessserverParseOptions(vlessserver_tstate_t *ts, const cJSON *settings)
{
    fallback_replay_config_t *replay = &ts->fallback_replay_config;
    if (! readBoolean(settings, "connect", true, &ts->allow_connect) ||
        ! readBoolean(settings, "udp", true, &ts->allow_udp) ||
        ! readBoolean(settings, "verbose", false, &ts->verbose) ||
        ! readDelay(settings,
                    "fallback-intentional-delay-ms",
                    kVlessServerDefaultFallbackIntentionalDelayMs,
                    &replay->delay_ms) ||
        ! readDelay(settings,
                    "fallback-intentional-delay-jitter-ms",
                    kVlessServerDefaultFallbackIntentionalDelayJitterMs,
                    &replay->jitter_ms))
        return false;

    if (! ts->allow_connect && ! ts->allow_udp)
    {
        LOGF("JSON Error: VlessServer must enable at least one of connect/udp");
        return false;
    }
    replay->max_batch_bytes  = kVlessServerMaxPendingBytes;
    replay->compact_ordinary = true;
    if (replay->delay_ms == 0 && replay->jitter_ms > 0)
    {
        LOGD("VlessServer: fallback-intentional-delay-jitter-ms is ignored because fallback-intentional-delay-ms is 0");
    }
    return true;
}

tunnel_t *vlessserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(vlessserver_tstate_t), sizeof(vlessserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    vlessserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON          *settings = node->node_settings_json;
    atomicLogRateLimiterInitialize(&ts->segmented_credential_log);

    t->fnInitU    = &vlessserverTunnelUpstreamInit;
    t->fnFinishU  = &vlessserverTunnelUpstreamFinish;
    t->fnPayloadU = &vlessserverTunnelUpstreamPayload;
    t->fnPauseU   = &vlessserverTunnelUpstreamPause;
    t->fnResumeU  = &vlessserverTunnelUpstreamResume;
    t->fnEstD     = &vlessserverTunnelDownstreamEst;
    t->fnFinishD  = &vlessserverTunnelDownstreamFinish;
    t->fnPayloadD = &vlessserverTunnelDownstreamPayload;
    t->fnPauseD   = &vlessserverTunnelDownstreamPause;
    t->fnResumeD  = &vlessserverTunnelDownstreamResume;

    t->onPrepare = &vlessserverTunnelOnPrepair;
    t->onDestroy = &vlessserverTunnelDestroy;

    if (! nodeHasNext(node))
    {
        LOGF("VlessServer: a next node is required for accepted VLESS traffic");
        vlessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: VlessServer->settings (object field) : The object was empty or invalid");
        vlessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! vlessserverParseOptions(ts, settings) || ! vlessserverParseAuthMode(ts, t, node, settings) ||
        ! vlessserverParseFallbackNode(ts, node, settings))
    {
        vlessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->auth_client_node != NULL || ts->fallback_node != NULL)
    {
        t->onChain = &vlessserverTunnelOnChain;
    }

    const bool                  stream   = ts->allow_connect;
    const bool                  datagram = ts->allow_udp;
    const enum node_layer_group logical_side =
        stream ? (datagram ? kNodeLayer4 : kNodeLayer4Stream) : kNodeLayer4Datagram;
    node->layer_group_next_node = logical_side;
    if (ts->user_controller_tunnel != NULL)
    {
        ts->user_controller_node.layer_group_prev_node = logical_side;
        ts->user_controller_node.layer_group_next_node = logical_side;
    }
    return t;
}
