#include "WireGuardServer/structure.h"
#include "loggers/network_logger.h"

enum
{
    kDefaultMaxUnauthenticatedIngress = 1024,
    kDefaultMaxPendingRekeyBytes      = 4U * 1024U * 1024U
};

static void absorb(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

bool wireguardserverReadLimits(server_t *state, const cJSON *settings)
{
    int64_t ingress = kDefaultMaxUnauthenticatedIngress;
    int64_t pending = kDefaultMaxPendingRekeyBytes;
    if (jsonGetObjectIntegerInRange(settings, "max-unauthenticated-ingress", 1, INT_MAX, &ingress) == kJsonValueInvalid)
    {
        LOGF("WireGuardServer: max-unauthenticated-ingress must be an integer between 1 and %d", INT_MAX);
        return false;
    }
    if (jsonGetObjectIntegerInRange(settings, "max-pending-rekey-bytes", 0, UINT32_MAX, &pending) == kJsonValueInvalid)
    {
        LOGF("WireGuardServer: max-pending-rekey-bytes must be an integer between 0 and 4294967295");
        return false;
    }
    state->max_unauthenticated_ingress = (unsigned) ingress;
    state->max_pending_rekey_bytes     = (size_t) pending;
    return true;
}

static bool configureEngine(server_t *state, const cJSON *settings)
{
    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(settings, "mode");
    if (! jsonObjectFieldStringsAreExact(settings, "mode") || ! cJSON_IsString(mode) ||
        (strcmp(mode->valuestring, "packet") != 0 && strcmp(mode->valuestring, "connection") != 0))
    {
        LOGF("WireGuardServer: invalid mode, expected packet or connection");
        return false;
    }
    state->connection                     = strcmp(mode->valuestring, "connection") == 0;
    const wireguard_callbacks_t callbacks = {
        .output          = wireguardserverOutput,
        .inner           = wireguardserverInner,
        .can_initiate    = wireguardserverCanInitiate,
        .can_transmit    = wireguardserverCanTransmit,
        .key_unavailable = wireguardserverKeyUnavailable,
        .authenticated   = wireguardserverAuthenticated,
        .candidate       = state->connection ? wireguardserverCandidate : NULL,
    };
    const cJSON *key = cJSON_GetObjectItemCaseSensitive(settings, "privatekey");
    if (! jsonObjectFieldStringsAreExact(settings, "privatekey") || ! cJSON_IsString(key) ||
        ! wireguardCommonInit(&state->engine, key->valuestring, state, callbacks))
    {
        LOGF("WireGuardServer: invalid privatekey or engine initialization failed");
        return false;
    }
    return wireguardCommonConfigureMtu(&state->engine, settings);
}

static bool configureConnectionMode(server_t *state, node_t *node)
{
    const cJSON *settings = node->node_settings_json;
    const cJSON *auth     = cJSON_GetObjectItemCaseSensitive(settings, "auth-client-node-name");
    if (! cJSON_IsString(auth) || auth->valuestring[0] == '\0' ||
        cJSON_GetObjectItemCaseSensitive(settings, "peers") != NULL ||
        cJSON_GetObjectItemCaseSensitive(settings, "presharedkey") != NULL)
    {
        LOGF("WireGuardServer: invalid connection settings, specify auth-client-node-name and omit peers and "
             "presharedkey");
        return false;
    }
    state->auth_node = nodemanagerGetConfigNodeByName(node->node_manager_config, auth->valuestring);
    if (state->auth_node == NULL || strcmp(state->auth_node->type, "AuthenticationClient") != 0)
    {
        LOGF("WireGuardServer: invalid auth-client-node-name, expected an AuthenticationClient node");
        return false;
    }
    return wireguardserverCreatePipeline(state, node);
}

static bool configurePacketMode(server_t *state, const cJSON *settings)
{
    if (cJSON_GetObjectItemCaseSensitive(settings, "tcp-congestion-control") != NULL)
    {
        LOGF("WireGuardServer: tcp-congestion-control requires connection mode");
        return false;
    }
    const cJSON *peers = cJSON_GetObjectItemCaseSensitive(settings, "peers");
    if (cJSON_GetObjectItemCaseSensitive(settings, "auth-client-node-name") != NULL || ! cJSON_IsArray(peers) ||
        cJSON_GetArraySize(peers) < 1)
    {
        LOGF("WireGuardServer: invalid packet settings, specify a nonempty peers array and omit auth-client-node-name");
        return false;
    }
    const cJSON *entry;
    cJSON_ArrayForEach(entry, peers)
    {
        if (cJSON_GetObjectItemCaseSensitive(entry, "endpoint") != NULL)
        {
            LOGF("WireGuardServer: invalid static peer, omit endpoint");
            return false;
        }
        size_t id;
        if (! wireguardCommonAddConfiguredPeer(&state->engine, entry, &id))
            return false;
        if (wireguardserverCreateBinding(state, peerLookupByPeerIndex(&state->engine, id), NULL) == NULL)
        {
            LOGF("WireGuardServer: invalid static peer binding, check for overlapping allowedips");
            return false;
        }
    }
    return true;
}

static void configureTunnelCallbacks(tunnel_t *t)
{
    t->onLineCleanup      = wireguardserverDetachIngress;
    t->onProtocolProgress = wireguardserverProgress;

    t->fnInitU          = wireguardserverTunnelUpstreamInit;
    t->fnInitD          = absorb;
    t->fnEstU           = absorb;
    t->fnEstD           = absorb;
    t->fnPayloadU       = wireguardserverTunnelUpstreamPayload;
    t->fnPayloadD       = wireguardserverTunnelDownstreamPayload;
    t->fnFinishU        = wireguardserverTunnelUpstreamFinish;
    t->fnFinishD        = wireguardserverTunnelDownstreamFinish;
    t->fnPacketPauseD   = absorb;
    t->fnPacketResumeD  = absorb;
    t->onPrepare        = wireguardserverTunnelOnPrepare;
    t->onStart          = wireguardserverTunnelOnStart;
    t->onQuiesceRequest = wireguardserverTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = wireguardserverTunnelOnWorkerQuiesce;
    t->onDestroy        = wireguardserverTunnelDestroy;
}

tunnel_t *wireguardserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(server_t), sizeof(server_line_t));
    if (t == NULL)
        return NULL;
    server_t *state = tunnelGetState(t);
    state->tunnel   = t;
    atomic_init(&state->ingress_count, 0);
    wireguardDispatchInit(&state->dispatch);
    if (! mutexTryInit(&state->bindings_lock))
    {
        tunnelDestroy(t);
        return NULL;
    }

    const cJSON *settings = node->node_settings_json;
    if (node->hash_next == 0)
    {
        LOGF("WireGuardServer: invalid next, specify a named next node");
        goto fail;
    }
    if (! jsonObjectFieldStringsAreExact(settings, "auth-client-node-name"))
    {
        LOGF("WireGuardServer: invalid auth-client-node-name");
        goto fail;
    }
    if (! wireguardserverReadLimits(state, settings) || ! configureEngine(state, settings))
        goto fail;
    const bool configured =
        state->connection ? configureConnectionMode(state, node) : configurePacketMode(state, settings);
    if (! configured)
        goto fail;

    if (state->connection)
        t->onDescribe = wireguardserverTunnelDescribe;
    configureTunnelCallbacks(t);
    t->separate_input_lines = true;
    return t;
fail:
    wireguardserverTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
