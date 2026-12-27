#include "structure.h"

#include "loggers/network_logger.h"

static void setupTunnelCallbacks(tunnel_t *t)
{
    t->onLineCleanup = udplistenerLinestateDestroy;
    t->fnInitD    = &udplistenerTunnelDownstreamInit;
    t->fnEstD     = &udplistenerTunnelDownstreamEst;
    t->fnFinishD  = &udplistenerTunnelDownstreamFinish;
    t->fnPayloadD = &udplistenerTunnelDownstreamPayload;
    t->fnPauseD   = &udplistenerTunnelDownstreamPause;
    t->fnResumeD  = &udplistenerTunnelDownstreamResume;

    t->onQuiesceRequest = &udplistenerTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = &udplistenerTunnelOnWorkerQuiesce;
    t->onWorkerStop     = &udplistenerTunnelOnWorkerStop;
    t->onDestroy        = &udplistenerTunnelDestroy;
}

static bool validateAndSetAddress(udplistener_tstate_t *state, const cJSON *settings)
{
    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: UdpListener->settings (object field) : The object was empty or invalid");
        return false;
    }

    if (! getStringFromJsonObject(&(state->listen_address), settings, "address"))
    {
        LOGF("JSON Error: UdpListener->settings->address (string field) : The data was empty or invalid");
        return false;
    }
    if (! getPositiveIntFromJsonObjectOrBoolDefault(&state->send_buffer_size,
                                                    settings,
                                                    "large-send-buffer",
                                                    kDefaultLargeSocketBufferSize,
                                                    kDefaultLargeSocketBufferSize))
    {
        LOGF("JSON Error: UdpListener->settings->large-send-buffer (boolean-or-positive-integer field) : The value was "
             "empty or invalid");
        return false;
    }
    if (! getPositiveIntFromJsonObjectOrBoolDefault(&state->recv_buffer_size,
                                                    settings,
                                                    "large-recv-buffer",
                                                    kDefaultLargeSocketBufferSize,
                                                    kDefaultLargeSocketBufferSize))
    {
        LOGF("JSON Error: UdpListener->settings->large-recv-buffer (boolean-or-positive-integer field) : The value was "
             "empty or invalid");
        return false;
    }

    return true;
}

static bool copyIpMaskList(vec_ipmask_t *dst, const vec_ipmask_t *src)
{
    /* socketfilteroptionInit() already gave both destination vectors owned
     * backing storage. Preserve it so socketfilteroptionDeInit() can release
     * the same allocations exactly once. */
    if (dst == src)
    {
        return true;
    }

    const isize_t initial_size = vec_ipmask_t_size(dst);
    const isize_t source_size  = vec_ipmask_t_size(src);

    if (source_size > ISIZE_MAX - initial_size)
    {
        return false;
    }
    const isize_t needed = initial_size + source_size;

    if (needed > PTRDIFF_MAX / (isize_t) sizeof(ipmask_t))
    {
        return false;
    }

    if (needed > vec_ipmask_t_capacity(dst))
    {
        const bool reserved = vec_ipmask_t_reserve(dst, needed);
        assert(reserved && vec_ipmask_t_capacity(dst) >= needed);
        discard reserved;
    }

    for (isize_t i = 0; i < source_size; ++i)
    {
        ipmask_t *entry = vec_ipmask_t_push(dst, *vec_ipmask_t_at(src, i));
        assert(entry != NULL);
        discard entry;
    }

    return true;
}

#ifdef UDPLISTENER_CREATE_TEST_HOOKS
bool udplistenerTestCopyIpMaskList(vec_ipmask_t *dst, const vec_ipmask_t *src)
{
    return copyIpMaskList(dst, src);
}
#endif

static bool setupFilterOptions(socket_filter_option_t *filter_opt, udplistener_tstate_t *state, const cJSON *settings)
{
    socketfilteroptionInit(filter_opt);
    const char *path = "UdpListener->settings";
    if (! socketfilteroptionParsePorts(filter_opt, settings, path) ||
        ! socketfilteroptionParseAcls(&state->white_list, &state->black_list, settings, path))
    {
        return false;
    }

    filter_opt->send_buffer_size = state->send_buffer_size;
    filter_opt->recv_buffer_size = state->recv_buffer_size;

    if (state->interface_name != NULL)
    {
        filter_opt->interface_name = stringDuplicate(state->interface_name);
    }
    getStringFromJsonObject(&(filter_opt->balance_group_name), settings, "balance-group");
    getIntFromJsonObject((int *) &(filter_opt->balance_group_interval), settings, "balance-interval");
    filter_opt->fwmark = state->fwmark;

    if (! copyIpMaskList(&filter_opt->white_list, &state->white_list) ||
        ! copyIpMaskList(&filter_opt->black_list, &state->black_list))
    {
        LOGF("UdpListener: failed to copy listener ACL into SocketManager filter options");
        return false;
    }

    filter_opt->host     = state->listen_address;
    filter_opt->protocol = IPPROTO_UDP;
    return true;
}

tunnel_t *udplistenerTunnelCreate(node_t *node)
{
    tunnel_t *t = adapterCreate(node, sizeof(udplistener_tstate_t), sizeof(udplistener_lstate_t), kAdapterChainHead);
    if (! t)
    {
        return NULL;
    }

    setupTunnelCallbacks(t);

    const cJSON          *settings = node->node_settings_json;
    udplistener_tstate_t *state    = tunnelGetState(t);

    state->white_list = vec_ipmask_t_init();
    state->black_list = vec_ipmask_t_init();

    if (! validateAndSetAddress(state, settings))
    {
        udplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    getStringFromJsonObject(&(state->interface_name), settings, "interface");
    getIntFromJsonObjectOrDefault(&(state->fwmark), settings, "fwmark", -1);

    socket_filter_option_t filter_opt;
    if (! setupFilterOptions(&filter_opt, state, settings))
    {
        socketfilteroptionDeInit(&filter_opt);
        udplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    state->workers_count     = (wid_t) getWorkersCount();
    state->worker_registries = memoryAllocateZero(sizeof(udplistener_worker_registry_t) * state->workers_count);
    for (wid_t wid = 0; wid < state->workers_count; ++wid)
    {
        state->worker_registries[wid].endpoints       = udplistener_endpoint_map_t_init();
        state->worker_registries[wid].next_generation = 1;
    }

    atomic_init(&state->dynamic_admission_open, true);
    socketacceptorRegister(t, filter_opt, onUdpListenerFilteredPayloadReceived);

    return t;
}
