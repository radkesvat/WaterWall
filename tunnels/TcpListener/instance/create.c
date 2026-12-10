#include "structure.h"

#include "loggers/network_logger.h"

static void initializeTunnelCallbacks(tunnel_t *t)
{
    t->fnInitD    = &tcplistenerTunnelDownStreamInit;
    t->fnEstD     = &tcplistenerTunnelDownStreamEst;
    t->fnFinD     = &tcplistenerTunnelDownStreamFinish;
    t->fnPayloadD = &tcplistenerTunnelDownStreamPayload;
    t->fnPauseD   = &tcplistenerTunnelDownStreamPause;
    t->fnResumeD  = &tcplistenerTunnelDownStreamResume;

    t->onStart          = &tcplistenerTunnelOnStart;
    t->onQuiesceRequest = &tcplistenerTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = &tcplistenerTunnelOnWorkerQuiesce;
    t->onWorkerStop     = &tcplistenerTunnelOnWorkerStop;
    t->onDestroy        = &tcplistenerTunnelDestroy;
}

static bool parseBasicSettings(tcplistener_tstate_t *state, const cJSON *settings)
{
    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: TcpListener->settings (object field) : The object was empty or invalid");
        return false;
    }

    getBoolFromJsonObjectOrDefault(&(state->option_tcp_no_delay), settings, "nodelay", true);
    state->linger_on_normal_close = true;
    if (jsonGetObjectBoolean(settings, "linger-on-normal-close", &state->linger_on_normal_close) == kJsonValueInvalid)
    {
        LOGF("JSON Error: TcpListener->settings->linger-on-normal-close must be a boolean");
        return false;
    }
    state->send_buffer_size_set = cJSON_GetObjectItemCaseSensitive(settings, "large-send-buffer") != NULL;
    state->recv_buffer_size_set = cJSON_GetObjectItemCaseSensitive(settings, "large-recv-buffer") != NULL;
    if (! getPositiveIntFromJsonObjectOrBoolDefault(
            &state->send_buffer_size, settings, "large-send-buffer", kDefaultLargeSocketBufferSize, 0))
    {
        LOGF("JSON Error: TcpListener->settings->large-send-buffer (boolean-or-positive-integer field) : The value was "
             "empty or invalid");
        return false;
    }
    if (! getPositiveIntFromJsonObjectOrBoolDefault(
            &state->recv_buffer_size, settings, "large-recv-buffer", kDefaultLargeSocketBufferSize, 0))
    {
        LOGF("JSON Error: TcpListener->settings->large-recv-buffer (boolean-or-positive-integer field) : The value was "
             "empty or invalid");
        return false;
    }

    if (! getStringFromJsonObject(&(state->listen_address), settings, "address"))
    {
        LOGF("JSON Error: TcpListener->settings->address (string field) : The data was empty or invalid");
        return false;
    }

    return true;
}

static bool parseIdleTimeoutMs(uint64_t *dest, const cJSON *settings, const char *key, uint64_t def)
{
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (value == NULL)
    {
        *dest = def;
        return true;
    }

    if (! cJSON_IsNumber(value) || value->valuedouble != (double) value->valueint || value->valueint <= 0)
    {
        LOGF("JSON Error: TcpListener->settings->%s (positive-integer milliseconds field) : The data was empty or "
             "invalid",
             key);
        return false;
    }

    *dest = (uint64_t) value->valueint;
    return true;
}

static bool parseIdleTimeoutSettings(tcplistener_tstate_t *state, const cJSON *settings)
{
    return parseIdleTimeoutMs(
               &state->initial_idle_timeout_ms, settings, "initial-idle-timeout-ms", kDefaultKeepAliveTimeOutMs) &&
           parseIdleTimeoutMs(
               &state->active_idle_timeout_ms, settings, "active-idle-timeout-ms", kEstablishedKeepAliveTimeOutMs);
}

static void parseIpMaskListEntry(const cJSON *list_item, vec_ipmask_t *target_list, const char *list_name, int index)
{
    char    *ip_str = NULL;
    ipmask_t ipmask;

    if (! getStringFromJson(&(ip_str), list_item) || ! verifyIPCdir(ip_str))
    {
        LOGF("JSON Error: TcpListener->settings->%s (array of strings field) index %d : The data was empty or invalid",
             list_name,
             index);
        memoryFree(ip_str);
        startupFailureRecord(1);
        return;
    }

    int parse_result = parseIPWithSubnetMask(ip_str, &(ipmask.ip), &(ipmask.mask));
    if (parse_result != 4 && parse_result != 6)
    {
        LOGF("TcpListener: stopping due to %s address [%d] \"%s\" parse failure", list_name, index, ip_str);
        memoryFree(ip_str);
        startupFailureRecord(1);
        return;
    }

    vec_ipmask_t_push(target_list, ipmask);
    memoryFree(ip_str);
}

static void parseIpMaskList(const cJSON *settings, const char *list_name, vec_ipmask_t *target_list)
{
    const cJSON *list = cJSON_GetObjectItemCaseSensitive(settings, list_name);
    if (! cJSON_IsArray(list))
    {
        return;
    }

    int          i         = 0;
    const cJSON *list_item = NULL;
    cJSON_ArrayForEach(list_item, list)
    {
        parseIpMaskListEntry(list_item, target_list, list_name, i);
        i++;
    }
}

static bool setupFilterOptions(socket_filter_option_t *filter_opt, tcplistener_tstate_t *state, const cJSON *settings)
{
    socketfilteroptionInit(filter_opt);
    if (! socketfilteroptionParsePorts(filter_opt, settings, "TcpListener->settings"))
    {
        return false;
    }

    filter_opt->no_delay         = state->option_tcp_no_delay;
    filter_opt->send_buffer_size = state->send_buffer_size;
    filter_opt->recv_buffer_size = state->recv_buffer_size;

    getStringFromJsonObject(&(filter_opt->interface_name), settings, "interface");
    getStringFromJsonObject(&(filter_opt->balance_group_name), settings, "balance-group");
    getIntFromJsonObject((int *) &(filter_opt->balance_group_interval), settings, "balance-interval");
    getIntFromJsonObjectOrDefault(&(filter_opt->fwmark), settings, "fwmark", -1);

    parseIpMaskList(settings, "whitelist", &filter_opt->white_list);
    parseIpMaskList(settings, "blacklist", &filter_opt->black_list);

    filter_opt->host     = state->listen_address;
    filter_opt->protocol = IPPROTO_TCP;
    return true;
}

tunnel_t *tcplistenerTunnelCreate(node_t *node)
{
    tunnel_t *t = adapterCreate(node, sizeof(tcplistener_tstate_t), sizeof(tcplistener_lstate_t), kAdapterChainHead);
    if (! t)
    {
        return NULL;
    }

    initializeTunnelCallbacks(t);

    tcplistener_tstate_t *state    = tunnelGetState(t);
    const cJSON          *settings = node->node_settings_json;

    if (! parseBasicSettings(state, settings) || ! parseIdleTimeoutSettings(state, settings))
    {
        tcplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    socket_filter_option_t filter_opt;
    if (! setupFilterOptions(&filter_opt, state, settings))
    {
        socketfilteroptionDeInit(&filter_opt);
        tcplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    state->idle_tables = memoryAllocateZero(sizeof(*state->idle_tables) * getWorkersCount());
    atomicStoreRelaxed(&state->stopping, false);
    socketacceptorRegister(t, filter_opt, tcplistenerOnInboundConnected);

    return t;
}
