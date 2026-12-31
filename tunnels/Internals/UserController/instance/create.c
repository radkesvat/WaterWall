#include "structure.h"

#include "loggers/network_logger.h"

bool usercontrollerCreateChild(node_t *child, tunnel_t *owner, usercontroller_payload_mode_resolver_t resolver)
{
    assert(child->type == NULL && child->instance == NULL);
    const node_t *node = tunnelGetNode(owner);
    if (nodeConfigureChild(child, nodeUserControllerGet(), node, ".user-controller", node->node_settings_json))
    {
        child->instance = nodemanagerCreateTunnelInstance(child);
        if (child->instance != NULL)
        {
            usercontrollerSetPayloadModeResolver(child->instance, owner, resolver);
            child->layer_group_prev_node = node->layer_group_next_node;
            child->layer_group_next_node = node->layer_group_next_node;
            return true;
        }
    }

    LOGF("%s: failed to create internal UserController", configPolicyDiagnostic(node->type ? node->type : "Node"));
    usercontrollerDestroyChild(child);
    return false;
}

bool usercontrollerDescribeOutput(topology_t *graph, tunnel_t *owner, tunnel_t *controller)
{
    tunnel_t *outbound = topologyNext(graph, owner);
    if (outbound == NULL || stringCompare(tunnelGetNode(outbound)->type, "UserController") == 0)
    {
        LOGF("%s: authenticated mode inserts its own UserController. Point next to the outbound node.",
             tunnelGetNode(owner)->type);
        return false;
    }
    return topologyAfter(graph, owner, controller);
}

static hash_t usercontrollerAuthenticationClientTypeHash(void)
{
    const char *type_name = "AuthenticationClient";
    return calcHashBytes(type_name, stringLength(type_name));
}

static bool parseAuthClientNode(usercontroller_tstate_t *ts, node_t *node, const char *auth_client_node_name)
{
    node_t *auth_client_node = nodemanagerGetConfigNodeByName(node->node_manager_config, auth_client_node_name);
    if (auth_client_node == NULL)
    {
        LOGF("UserController: auth-client-node-name \"%s\" was not found", auth_client_node_name);
        return false;
    }

    if (auth_client_node == node)
    {
        LOGF("UserController: auth-client-node-name must not point back to UserController itself");
        return false;
    }

    if (auth_client_node->hash_type != usercontrollerAuthenticationClientTypeHash())
    {
        LOGF("UserController: auth-client-node-name \"%s\" must point to an AuthenticationClient node",
             auth_client_node_name);
        return false;
    }

    ts->auth_client_node = auth_client_node;
    return true;
}

static bool parseSettings(usercontroller_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *auth_node_json = cJSON_GetObjectItemCaseSensitive(settings, "auth-client-node-name");
    int          sweep_interval_ms;

    if (! cJSON_IsString(auth_node_json) || auth_node_json->valuestring == NULL ||
        auth_node_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: UserController->settings->auth-client-node-name (string field) must be a non-empty string");
        return false;
    }

    getBoolFromJsonObjectOrDefault(&ts->verbose, settings, "verbose", false);
    getIntFromJsonObjectOrDefault(
        &sweep_interval_ms, settings, "sweep-interval-ms", kUserControllerDefaultSweepIntervalMs);
    if (sweep_interval_ms < 1)
    {
        LOGF("JSON Error: UserController->settings->sweep-interval-ms (int field) must be >= 1");
        return false;
    }
    ts->sweep_interval_ms = (uint32_t) sweep_interval_ms;

    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(settings, "payload-mode");
    if (mode != NULL)
    {
        if (cJSON_IsString(mode) && stringCompare(mode->valuestring, "stream") == 0)
        {
            ts->fixed_payload_mode = kUserControllerPayloadStream;
        }
        else if (cJSON_IsString(mode) && stringCompare(mode->valuestring, "datagram") == 0)
        {
            ts->fixed_payload_mode = kUserControllerPayloadDatagram;
        }
        else if (cJSON_IsString(mode) && stringCompare(mode->valuestring, "dest_context->protocol") == 0)
        {
            ts->payload_mode_from_destination = true;
        }
        else
        {
            LOGF("JSON Error: UserController->settings->payload-mode must be stream, datagram, or "
                 "dest_context->protocol");
            return false;
        }
    }

    return parseAuthClientNode(ts, node, auth_node_json->valuestring);
}

tunnel_t *usercontrollerTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(usercontroller_tstate_t), kLineStateSize);
    if (! t)
    {
        return NULL;
    }

    usercontroller_tstate_t *ts       = tunnelGetState(t);
    const cJSON             *settings = node->node_settings_json;

    t->startup.needs = kStartupApplication;
    t->onLineCleanup = usercontrollerLinestateDestroy;
    t->fnInitU    = &usercontrollerTunnelUpstreamInit;
    t->fnEstU     = &usercontrollerTunnelUpstreamEst;
    t->fnFinishU  = &usercontrollerTunnelUpstreamFinish;
    t->fnPayloadU = &usercontrollerTunnelUpstreamPayload;
    usercontrollerBindBandwidth(t);

    t->fnEstD     = &usercontrollerTunnelDownstreamEst;
    t->fnInitD    = &usercontrollerTunnelDownstreamInit;
    t->fnFinishD  = &usercontrollerTunnelDownstreamFinish;
    t->fnPayloadD = &usercontrollerTunnelDownstreamPayload;

    t->onPrepare        = &usercontrollerTunnelOnPrepare;
    t->onStart          = &usercontrollerTunnelOnStart;
    t->onQuiesceRequest = &usercontrollerTunnelOnQuiesceRequest;
    t->onWorkerStop     = &usercontrollerTunnelOnWorkerStop;
    t->onWorkerQuiesce  = &usercontrollerTunnelOnWorkerQuiesce;
    t->onDestroy        = &usercontrollerTunnelDestroy;

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: UserController->settings (object field) : The object was empty or invalid");
        tunnelDestroy(t);
        return NULL;
    }

    ts->worker_count  = getWorkersCount();
    ts->worker_states = memoryAllocateZero(sizeof(*ts->worker_states) * ts->worker_count);
    if (! parseSettings(ts, node, settings))
    {
        usercontrollerTunnelstateDestroy(ts);
        tunnelDestroy(t);
        return NULL;
    }

    if (ts->fixed_payload_mode != 0)
    {
        const enum node_layer_group side =
            ts->fixed_payload_mode == kUserControllerPayloadDatagram ? kNodeLayer4Datagram : kNodeLayer4Stream;
        node->layer_group_prev_node = side;
        node->layer_group_next_node = side;
    }
    return t;
}
