#include "internal.h"

#include "UserController/interface.h"

#include "loggers/network_logger.h"

static hash_t socks5serverAuthenticationClientTypeHash(void)
{
    const char *type_name = "AuthenticationClient";
    return calcHashBytes(type_name, stringLength(type_name));
}

static bool rejectLegacyAuthSettings(const cJSON *settings)
{
    const char *legacy_keys[] = {"username", "password", "users", "accounts"};

    for (size_t i = 0; i < ARRAY_SIZE(legacy_keys); ++i)
    {
        if (cJSON_GetObjectItemCaseSensitive(settings, legacy_keys[i]) != NULL)
        {
            LOGF("JSON Error: Socks5Server->settings->%s is no longer supported; use auth-client-node-name",
                 legacy_keys[i]);
            return false;
        }
    }

    return true;
}

static bool parseAuthClientNode(socks5server_tstate_t *ts, node_t *node, const char *auth_client_node_name)
{
    node_t *auth_client_node = nodemanagerGetConfigNodeByName(node->node_manager_config, auth_client_node_name);
    if (auth_client_node == NULL)
    {
        LOGF("Socks5Server: auth-client-node-name \"%s\" was not found", auth_client_node_name);
        return false;
    }

    if (auth_client_node == node)
    {
        LOGF("Socks5Server: auth-client-node-name must not point back to Socks5Server itself");
        return false;
    }

    if (auth_client_node->hash_type != socks5serverAuthenticationClientTypeHash())
    {
        LOGF("Socks5Server: auth-client-node-name \"%s\" must point to an AuthenticationClient node",
             auth_client_node_name);
        return false;
    }

    ts->auth_client_node = auth_client_node;
    return true;
}

static bool parseAuthenticationMode(socks5server_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const char *auth_node = NULL;
    if (jsonGetObjectNonEmptyString(settings, "auth-client-node-name", &auth_node) == kJsonValueInvalid ||
        ! jsonObjectFieldStringsAreExact(settings, "auth-client-node-name"))
    {
        LOGF("JSON Error: Socks5Server->settings->auth-client-node-name must be a non-empty string");
        return false;
    }

    if (ts->no_auth)
    {
        if (auth_node != NULL)
        {
            LOGF("JSON Error: Socks5Server->settings cannot set both auth-client-node-name and no-auth=true");
            return false;
        }
        return true;
    }

    if (auth_node == NULL)
    {
        LOGF("JSON Error: Socks5Server->settings requires auth-client-node-name unless no-auth is explicitly true");
        return false;
    }

    return parseAuthClientNode(ts, node, auth_node);
}

static bool parseUdpReplyAddress(socks5server_tstate_t *ts, const cJSON *settings)
{
    const cJSON *ipv4_json = getJsonObjectItemByKeys(settings, "ipv4", "udp-ipv4", NULL);

    if (ipv4_json == NULL)
    {
        if (! ts->allow_udp)
            return true;
        LOGF("JSON Error: Socks5Server->settings->ipv4 is required when udp is enabled");
        return false;
    }

    if (! cJSON_IsString(ipv4_json) || ! jsonObjectFieldStringsAreExact(settings, ipv4_json->string) ||
        ! ip4addr_aton(ipv4_json->valuestring, ip_2_ip4(&ts->udp_reply_ip)))
    {
        LOGF("JSON Error: Socks5Server->settings->%s must be a valid IPv4 address", ipv4_json->string);
        return false;
    }

    ts->udp_reply_ip.type = IPADDR_TYPE_V4;
    return true;
}

static bool readBoolean(const cJSON *settings, const char *key, bool default_value, bool *out)
{
    *out = default_value;
    if (jsonGetObjectBoolean(settings, key, out) == kJsonValueInvalid)
    {
        LOGF("JSON Error: Socks5Server->settings->%s must be a boolean", key);
        return false;
    }
    return true;
}

static bool parseOptions(socks5server_tstate_t *ts, const cJSON *settings)
{
    if (! readBoolean(settings, "connect", true, &ts->allow_connect) ||
        ! readBoolean(settings, "udp", false, &ts->allow_udp) ||
        ! readBoolean(settings, "verbose", false, &ts->verbose) ||
        ! readBoolean(settings, "no-auth", false, &ts->no_auth))
        return false;

    if (! ts->allow_connect && ! ts->allow_udp)
    {
        LOGF("JSON Error: Socks5Server must enable at least one of connect/udp");
        return false;
    }

    // UserController reads this shared setting as an int.
    int64_t interval;
    if (jsonGetObjectIntegerInRange(settings, "sweep-interval-ms", 1, INT_MAX, &interval) == kJsonValueInvalid)
    {
        LOGF("JSON Error: Socks5Server->settings->sweep-interval-ms must be an integer in [1, %d]", INT_MAX);
        return false;
    }
    return true;
}

static usercontroller_payload_mode_t socks5serverResolvePayloadMode(tunnel_t *owner, line_t *line)
{
    const socks5server_lstate_t *ls = lineGetState(line, owner);
    return ls->kind == kSocks5ServerLineKindUdpRemote ? kUserControllerPayloadDatagram : kUserControllerPayloadStream;
}

static bool socks5serverCreateUserControllerTunnel(tunnel_t *t, node_t *node)
{
    socks5server_tstate_t *ts = tunnelGetState(t);

    if (! nodeConfigureChild(&ts->user_controller_node,
                             nodeUserControllerGet(),
                             node,
                             ".user-controller",
                             kNodeChildLinkOwnerNext,
                             node->node_settings_json))
    {
        LOGF("Socks5Server: failed to configure internal UserController node");
        return false;
    }

    ts->user_controller_tunnel = nodemanagerCreateTunnelInstance(&ts->user_controller_node);
    if (ts->user_controller_tunnel == NULL)
    {
        LOGF("Socks5Server: failed to create internal UserController");
        return false;
    }

    usercontrollerSetPayloadModeResolver(ts->user_controller_tunnel, t, socks5serverResolvePayloadMode);
    ts->user_controller_node.instance = ts->user_controller_tunnel;
    return true;
}

tunnel_t *socks5serverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(socks5server_tstate_t), sizeof(socks5server_lstate_t));
    if (! t)
    {
        return NULL;
    }

    socks5server_tstate_t *ts       = tunnelGetState(t);
    const cJSON           *settings = node->node_settings_json;
    atomicLogRateLimiterInitialize(&ts->auth_rejection_log);

    t->fnInitU    = &socks5serverTunnelUpstreamInit;
    t->fnEstU     = &socks5serverTunnelUpstreamEst;
    t->fnFinishU  = &socks5serverTunnelUpstreamFinish;
    t->fnPayloadU = &socks5serverTunnelUpstreamPayload;
    t->fnPauseU   = &socks5serverTunnelUpstreamPause;
    t->fnResumeU  = &socks5serverTunnelUpstreamResume;

    t->fnInitD    = &socks5serverTunnelDownstreamInit;
    t->fnEstD     = &socks5serverTunnelDownstreamEst;
    t->fnFinishD  = &socks5serverTunnelDownstreamFinish;
    t->fnPayloadD = &socks5serverTunnelDownstreamPayload;
    t->fnPauseD   = &socks5serverTunnelDownstreamPause;
    t->fnResumeD  = &socks5serverTunnelDownstreamResume;

    t->onPrepare = &socks5serverTunnelOnPrepare;
    t->onChain   = &socks5serverTunnelOnChain;

    t->onLineCleanup = socks5serverCleanup;
    t->onDestroy = &socks5serverTunnelDestroy;

    if (! nodeHasNext(node))
    {
        LOGF("Socks5Server: a next node is required");
        tunnelDestroy(t);
        return NULL;
    }

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: Socks5Server->settings (object field) : The object was empty or invalid");
        tunnelDestroy(t);
        return NULL;
    }

    if (! parseOptions(ts, settings) || ! rejectLegacyAuthSettings(settings) ||
        ! parseAuthenticationMode(ts, node, settings) || ! parseUdpReplyAddress(ts, settings) ||
        (! ts->no_auth && ! socks5serverCreateUserControllerTunnel(t, node)))
    {
        socks5serverTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->allow_udp)
    {
        ts->workers_count       = getWorkersCount();
        ts->worker_associations = memoryAllocate(sizeof(*ts->worker_associations) * ts->workers_count);
        for (wid_t wid = 0; wid < ts->workers_count; ++wid)
            ts->worker_associations[wid] = socks5server_assoc_map_t_init();
    }
    else
    {
        node->required_padding_left = 0;
        node->layer_group_prev_node = kNodeLayer4Stream;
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
