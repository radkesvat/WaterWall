#include "internal.h"

#include "UserController/interface.h"

#include "loggers/network_logger.h"

enum
{
    kTrojanServerDefaultFallbackIntentionalDelayMs       = 7,
    kTrojanServerDefaultFallbackIntentionalDelayJitterMs = 1
};

static hash_t trojanserverAuthenticationClientTypeHash(void)
{
    const char *type_name = "AuthenticationClient";
    return calcHashBytes(type_name, stringLength(type_name));
}

static bool parseAuthClientNode(trojanserver_tstate_t *ts, node_t *node, const char *auth_client_node_name)
{
    node_t *auth_client_node = nodemanagerGetConfigNodeByName(node->node_manager_config, auth_client_node_name);
    if (auth_client_node == NULL)
    {
        LOGF("TrojanServer: auth-client-node-name \"%s\" was not found", auth_client_node_name);
        return false;
    }

    if (auth_client_node == node)
    {
        LOGF("TrojanServer: auth-client-node-name must not point back to TrojanServer itself");
        return false;
    }

    if (auth_client_node->hash_type != trojanserverAuthenticationClientTypeHash())
    {
        LOGF("TrojanServer: auth-client-node-name \"%s\" must point to an AuthenticationClient node",
             auth_client_node_name);
        return false;
    }

    ts->auth_client_node = auth_client_node;
    return true;
}

static bool parseFallbackNode(trojanserver_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *fallback_json = getJsonObjectItemByKeys(settings, "fallback-node-name", "fallback-node", "fallback");

    if (fallback_json == NULL)
    {
        ts->fallback_node = NULL;
        return true;
    }

    if (! cJSON_IsString(fallback_json) || fallback_json->valuestring == NULL || fallback_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: TrojanServer->settings->fallback-node-name (string field) must be a non-empty string");
        return false;
    }

    node_t *fallback_node = nodemanagerGetConfigNodeByName(node->node_manager_config, fallback_json->valuestring);
    if (fallback_node == NULL)
    {
        LOGF("TrojanServer: fallback node \"%s\" was not found", fallback_json->valuestring);
        return false;
    }

    if (fallback_node == node)
    {
        LOGF("TrojanServer: fallback node must not point back to TrojanServer itself");
        return false;
    }

    ts->fallback_node = fallback_node;
    return true;
}

static usercontroller_payload_mode_t trojanserverResolvePayloadMode(tunnel_t *owner, line_t *line)
{
    const trojanserver_lstate_t *ls = lineGetState(line, owner);
    return ls->line_kind == kTrojanServerLineKindUdpRemote ? kUserControllerPayloadDatagram
                                                           : kUserControllerPayloadStream;
}

static bool trojanserverCreateUserControllerTunnel(tunnel_t *t, node_t *node)
{
    trojanserver_tstate_t *ts = tunnelGetState(t);

    if (! nodeConfigureChild(&ts->user_controller_node,
                             nodeUserControllerGet(),
                             node,
                             ".user-controller",
                             kNodeChildLinkOwnerNext,
                             node->node_settings_json))
    {
        LOGF("TrojanServer: failed to configure internal UserController node");
        return false;
    }

    ts->user_controller_tunnel = nodemanagerCreateTunnelInstance(&ts->user_controller_node);
    if (ts->user_controller_tunnel == NULL)
    {
        LOGF("TrojanServer: failed to create internal UserController");
        return false;
    }

    usercontrollerSetPayloadModeResolver(ts->user_controller_tunnel, t, trojanserverResolvePayloadMode);
    ts->user_controller_node.instance = ts->user_controller_tunnel;
    return true;
}

static bool trojanserverParsePasswordValue(trojanserver_tstate_t *ts, const cJSON *item, const char *path,
                                           const char *username)
{
    if (! cJSON_IsString(item) || item->valuestring == NULL || item->valuestring[0] == '\0')
    {
        LOGF("JSON Error: TrojanServer->settings->%s must be a non-empty password string", path);
        return false;
    }

    const char   *password = item->valuestring;
    sha224_hash_t digest   = {0};
    if (UNLIKELY(wCryptoSHA224(&digest, (const unsigned char *) password, stringLength(password)) != kWCryptoOk))
    {
        memoryZero(&digest, sizeof(digest));
        LOGF("TrojanServer: failed to calculate SHA224 password digest");
        return false;
    }

    trojanserver_user_t *user = &ts->users[ts->user_count];
    memoryCopy(user->sha224, digest.bytes, sizeof(user->sha224));
    memoryZero(&digest, sizeof(digest));
    user->username = stringDuplicate(username);
    user->password = stringDuplicate(password);
    ++ts->user_count;
    return true;
}

static bool trojanserverParseUserEntry(trojanserver_tstate_t *ts, const cJSON *item, const char *path)
{
    if (cJSON_IsString(item))
    {
        return trojanserverParsePasswordValue(ts, item, path, NULL);
    }

    if (! cJSON_IsObject(item))
    {
        LOGF("JSON Error: TrojanServer->settings->%s must be a password string or object", path);
        return false;
    }

    const cJSON *password = cJSON_GetObjectItemCaseSensitive(item, "password");
    const cJSON *pass     = cJSON_GetObjectItemCaseSensitive(item, "pass");
    if ((password != NULL) + (pass != NULL) != 1)
    {
        LOGF("JSON Error: TrojanServer->settings->%s object must contain exactly one of password or pass", path);
        return false;
    }
    if (password == NULL)
        password = pass;

    const cJSON *username      = cJSON_GetObjectItemCaseSensitive(item, "username");
    const char  *username_text = NULL;
    if (username != NULL)
    {
        if (! cJSON_IsString(username) || username->valuestring == NULL || username->valuestring[0] == '\0')
        {
            LOGF("JSON Error: TrojanServer->settings->%s->username must be a non-empty string when provided", path);
            return false;
        }
        username_text = username->valuestring;
    }

    return trojanserverParsePasswordValue(ts, password, path, username_text);
}

static bool trojanserverParseUsers(trojanserver_tstate_t *ts, const cJSON *settings)
{
    const cJSON *password  = cJSON_GetObjectItemCaseSensitive(settings, "password");
    const cJSON *pass      = cJSON_GetObjectItemCaseSensitive(settings, "pass");
    const cJSON *passwords = cJSON_GetObjectItemCaseSensitive(settings, "passwords");
    const cJSON *users     = cJSON_GetObjectItemCaseSensitive(settings, "users");
    const cJSON *clients   = cJSON_GetObjectItemCaseSensitive(settings, "clients");
    if (password != NULL && pass != NULL)
    {
        LOGF("JSON Error: TrojanServer->settings must use either password or pass, not both");
        return false;
    }
    if (users != NULL && clients != NULL)
    {
        LOGF("JSON Error: TrojanServer->settings must use either users or clients, not both");
        return false;
    }
    if (password == NULL)
        password = pass;

    const cJSON *arrays[] = {passwords, users != NULL ? users : clients};
    uint64_t     count    = password != NULL;
    for (size_t i = 0; i < ARRAY_SIZE(arrays); ++i)
    {
        const cJSON *array = arrays[i];
        if (array == NULL)
            continue;
        if (! cJSON_IsArray(array) || array->child == NULL)
        {
            LOGF("JSON Error: TrojanServer->settings->%s must be a non-empty array", array->string);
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
        LOGF("JSON Error: TrojanServer->settings requires at least one password, passwords, users, or clients entry");
        return false;
    }
    if (count > UINT32_MAX || count > SIZE_MAX / sizeof(*ts->users))
    {
        LOGF("TrojanServer: too many configured users");
        return false;
    }

    /* Cleanup owns only the successfully parsed prefix on a configuration error. */
    ts->users = memoryAllocate((size_t) count * sizeof(*ts->users));
    if (password != NULL && ! trojanserverParsePasswordValue(ts, password, password->string, NULL))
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
            if (! trojanserverParseUserEntry(ts, item, path))
                return false;
        }
    }

    assert(ts->user_count == count);
    if (ts->user_count == 1)
        return true;

    qsort(ts->users, ts->user_count, sizeof(*ts->users), trojanserverCompareUserHash);
    for (uint32_t i = 1; i < ts->user_count; ++i)
    {
        if (trojanserverCompareUserHash(&ts->users[i - 1], &ts->users[i]) == 0)
        {
            LOGF("JSON Error: TrojanServer->settings contains a duplicate local password");
            return false;
        }
    }
    return true;
}

static bool trojanserverHasLocalUserSettings(const cJSON *settings)
{
    return cJSON_GetObjectItemCaseSensitive(settings, "password") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "pass") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "passwords") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "users") != NULL ||
           cJSON_GetObjectItemCaseSensitive(settings, "clients") != NULL;
}

static bool trojanserverParseAuthMode(trojanserver_tstate_t *ts, tunnel_t *t, node_t *node, const cJSON *settings)
{
    const char *no_auth_key = "no-auth";
    if (! jsonObjectFieldStringsAreExact(settings, no_auth_key))
    {
        LOGF("JSON Error: TrojanServer->settings->no-auth requires an exact key");
        return false;
    }

    const cJSON *no_auth_json = NULL;
    for (const cJSON *field = settings->child; field != NULL; field = field->next)
    {
        if (field->string == NULL || strcmp(field->string, no_auth_key) != 0)
            continue;
        if (no_auth_json != NULL || ! cJSON_IsBool(field))
        {
            LOGF("JSON Error: TrojanServer->settings->no-auth must be a single boolean field");
            return false;
        }
        no_auth_json = field;
    }
    ts->no_auth                 = cJSON_IsTrue(no_auth_json);
    const cJSON *auth_node_json = cJSON_GetObjectItemCaseSensitive(settings, "auth-client-node-name");

    if (ts->no_auth)
    {
        if (auth_node_json != NULL || trojanserverHasLocalUserSettings(settings))
        {
            LOGF("JSON Error: TrojanServer->settings cannot combine no-auth=true with auth-client-node-name or local "
                 "credential settings");
            return false;
        }
        return true;
    }

    if (auth_node_json == NULL)
    {
        return trojanserverParseUsers(ts, settings);
    }

    if (! cJSON_IsString(auth_node_json) || auth_node_json->valuestring == NULL ||
        auth_node_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: TrojanServer->settings->auth-client-node-name (string field) must be a non-empty string");
        return false;
    }

    if (trojanserverHasLocalUserSettings(settings))
    {
        LOGF("JSON Error: TrojanServer auth-client mode uses the AuthenticationClient users database; remove local "
             "password/passwords/users/clients settings");
        return false;
    }

    return parseAuthClientNode(ts, node, auth_node_json->valuestring) &&
           trojanserverCreateUserControllerTunnel(t, node);
}

static bool readBoolean(const cJSON *settings, const char *key, bool default_value, bool *out)
{
    *out = default_value;
    if (jsonGetObjectBoolean(settings, key, out) == kJsonValueInvalid)
    {
        LOGF("JSON Error: TrojanServer->settings->%s must be a boolean", key);
        return false;
    }
    return true;
}

static bool readDelay(const cJSON *settings, const char *key, uint32_t default_ms, uint32_t *out)
{
    int64_t value = default_ms;
    if (jsonGetObjectIntegerInRange(settings, key, 0, UINT32_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("JSON Error: TrojanServer->settings->%s must be an integer in [0, 4294967295]", key);
        return false;
    }
    *out = (uint32_t) value;
    return true;
}

static bool trojanserverParseOptions(trojanserver_tstate_t *ts, const cJSON *settings)
{
    fallback_replay_config_t *replay = &ts->fallback_replay_config;
    if (! readBoolean(settings, "connect", true, &ts->allow_connect) ||
        ! readBoolean(settings, "udp", true, &ts->allow_udp) ||
        ! readBoolean(settings, "verbose", false, &ts->verbose) ||
        ! readDelay(settings,
                    "fallback-intentional-delay-ms",
                    kTrojanServerDefaultFallbackIntentionalDelayMs,
                    &replay->delay_ms) ||
        ! readDelay(settings,
                    "fallback-intentional-delay-jitter-ms",
                    kTrojanServerDefaultFallbackIntentionalDelayJitterMs,
                    &replay->jitter_ms))
        return false;

    if (! ts->allow_connect && ! ts->allow_udp)
    {
        LOGF("JSON Error: TrojanServer must enable at least one of connect/udp");
        return false;
    }
    replay->max_batch_bytes  = kTrojanServerMaxPendingBytes;
    replay->compact_ordinary = true;
    replay->zero_delay_mode  = kFallbackReplayCallerDriven;
    if (replay->delay_ms == 0 && replay->jitter_ms > 0)
    {
        LOGD(
            "TrojanServer: fallback-intentional-delay-jitter-ms is ignored because fallback-intentional-delay-ms is 0");
    }
    return true;
}

tunnel_t *trojanserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(trojanserver_tstate_t), sizeof(trojanserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    trojanserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON           *settings = node->node_settings_json;

    t->fnInitU    = &trojanserverTunnelUpstreamInit;
    t->fnFinishU  = &trojanserverTunnelUpstreamFinish;
    t->fnPayloadU = &trojanserverTunnelUpstreamPayload;
    t->fnPauseU   = &trojanserverTunnelUpstreamPause;
    t->fnResumeU  = &trojanserverTunnelUpstreamResume;
    t->fnEstD     = &trojanserverTunnelDownstreamEst;
    t->fnFinishD  = &trojanserverTunnelDownstreamFinish;
    t->fnPayloadD = &trojanserverTunnelDownstreamPayload;
    t->fnPauseD   = &trojanserverTunnelDownstreamPause;
    t->fnResumeD  = &trojanserverTunnelDownstreamResume;

    t->onPrepare = &trojanserverTunnelOnPrepair;
    t->onDestroy = &trojanserverTunnelDestroy;

    if (! nodeHasNext(node))
    {
        LOGF("TrojanServer: a next node is required for Trojan traffic");
        trojanserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: TrojanServer->settings (object field) : The object was empty or invalid");
        trojanserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! trojanserverParseOptions(ts, settings) || ! trojanserverParseAuthMode(ts, t, node, settings) ||
        ! parseFallbackNode(ts, node, settings))
    {
        trojanserverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->auth_client_node != NULL || ts->fallback_node != NULL)
    {
        t->onChain = &trojanserverTunnelOnChain;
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
