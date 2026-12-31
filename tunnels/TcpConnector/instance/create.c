#include "structure.h"
#include "tunnel_startup.h"

#include "DomainResolver/interface.h"

#include "loggers/network_logger.h"

static void initializeTunnelCallbacks(tunnel_t *t)
{
    t->fnInitU           = &tcpconnectorTunnelUpstreamInit;
    t->fnFinishU         = &tcpconnectorTunnelUpstreamFinish;
    t->onLineCleanup     = tcpAdapterCleanup;
    t->fnPayloadU        = &tcpconnectorTunnelUpstreamPayload;
    t->onRetryDownstream = tcpAdapterRetryRead;

    t->onDescribe      = &tcpconnectorTunnelDescribe;
    t->onStart         = &tcpconnectorTunnelOnStart;
    t->onWorkerQuiesce = &tcpconnectorTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &tcpconnectorTunnelOnWorkerStop;
    t->onDestroy       = &tcpconnectorTunnelDestroy;
}

static bool tcpconnectorCreateInternalDomainResolver(tunnel_t *t, node_t *node)
{
    tcpconnector_tstate_t *ts = tunnelGetState(t);

    if (! domainresolverCreateChild(&ts->domain_resolver, node, &ts->dns_policy))
        return false;

    domainresolverTunnelUseLineStrategy(ts->domain_resolver.instance, true);
    domainresolverTunnelSetPrepareHook(ts->domain_resolver.instance,
                                       t,
                                       sizeof(tcpconnector_prepared_connection_t),
                                       tcpconnectorDomainResolverPrepare,
                                       NULL);
    return true;
}

static bool parseBasicSettings(tcpconnector_tstate_t *state, const cJSON *settings)
{
    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: TcpConnector->settings (object field) : The object was empty or invalid");
        return false;
    }

    state->linger_on_normal_close = true;
    if (jsonGetObjectBoolean(settings, "linger-on-normal-close", &state->linger_on_normal_close) == kJsonValueInvalid)
    {
        LOGF("JSON Error: TcpConnector->settings->linger-on-normal-close must be a boolean");
        return false;
    }
    int64_t linger_max_discard_bytes = 1024 * 1024;
    if (jsonGetObjectIntegerInRange(settings, "linger-max-discard-bytes", 0, INT64_MAX, &linger_max_discard_bytes) ==
        kJsonValueInvalid)
    {
        LOGF("JSON Error: TcpConnector->settings->linger-max-discard-bytes must be an integer between 0 and "
             "9223372036854775807");
        return false;
    }
    state->linger_max_discard_bytes = (uint64_t) linger_max_discard_bytes;

    const dns_policy_defaults_t dns_defaults = {
        .resolve          = true,
        .strategy         = GSTATE.domain_strategy,
        .core_strategy    = GSTATE.domain_strategy,
        .require_dns_next = true,
    };
    return dnsPolicyParseSettings(&state->dns_policy, settings, &dns_defaults, "TcpConnector->settings");
}

static bool parseSocketBuffer(int *size, bool *configured, const cJSON *settings, const char *key, const char *path)
{
    if (cJSON_GetObjectItemCaseSensitive(settings, key) == NULL)
        return true;

    if (! getPositiveIntFromJsonObjectOrBoolDefault(size, settings, key, kDefaultLargeSocketBufferSize, 0))
    {
        LOGF("JSON Error: %s->%s (boolean-or-positive-integer field) : The value was empty or invalid", path, key);
        return false;
    }
    *configured = true;
    return true;
}

static bool parseSocketBinding(const char **value, const cJSON *settings, const char *key, const char *path,
                               bool is_override)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (item == NULL)
        return true;

    // Top-level bindings ignore non-strings. An override must use null to clear an inherited value.
    *value = cJSON_GetStringValue(item);
    if (is_override && *value == NULL && ! cJSON_IsNull(item))
    {
        LOGF("JSON Error: %s->%s (string or null field) : The value was invalid", path, key);
        return false;
    }
    return true;
}

static bool parseSocketOptions(tcpconnector_socket_options_t *options, const cJSON *settings, const char *path,
                               bool is_override)
{
    getBoolFromJsonObject(&options->option_tcp_no_delay, settings, "nodelay");
    getBoolFromJsonObject(&options->option_tcp_fast_open, settings, "fastopen");
    getIntFromJsonObject(&options->fwmark, settings, "fwmark");

    if (! parseSocketBuffer(
            &options->send_buffer_size, &options->send_buffer_size_set, settings, "large-send-buffer", path) ||
        ! parseSocketBuffer(
            &options->recv_buffer_size, &options->recv_buffer_size_set, settings, "large-recv-buffer", path) ||
        ! parseSocketBinding(&options->interface_name, settings, "interface", path, is_override) ||
        ! parseSocketBinding(&options->source_ip, settings, "source-ip", path, is_override))
        return false;

    if (options->source_ip != NULL && ! addressIsIp(options->source_ip))
    {
        LOGF("JSON Error: %s->source-ip (string field) : The value must be a valid IP address", path);
        return false;
    }
    return true;
}

static bool parseDestinationWeight(const cJSON *settings, const char *error_path, uint32_t *weight)
{
    int64_t value;
    if (jsonGetObjectIntegerInRange(settings, "weight", 1, UINT32_MAX, &value) != kJsonValuePresent)
    {
        LOGF("JSON Error: %s->weight must be an integer between 1 and 4294967295", error_path);
        return false;
    }

    *weight = (uint32_t) value;
    return true;
}

static const cJSON *getDestinationArraySettings(const cJSON *settings)
{
    const cJSON *jaddresses    = cJSON_GetObjectItemCaseSensitive(settings, "addresses");
    const cJSON *jadresses     = cJSON_GetObjectItemCaseSensitive(settings, "adresses");
    const cJSON *jdestinations = cJSON_GetObjectItemCaseSensitive(settings, "destinations");

    if ((jaddresses != NULL) + (jadresses != NULL) + (jdestinations != NULL) > 1)
    {
        LOGF("JSON Error: TcpConnector->settings : Use one destination array spelling");
        startupFailureRecord(1);
        return NULL;
    }

    if (jaddresses != NULL)
    {
        return jaddresses;
    }

    return jadresses != NULL ? jadresses : jdestinations;
}

static bool parseDestinationAddress(tcpconnector_destination_t *destination, const cJSON *settings,
                                    const char *error_path)
{
    destination->dest_addr_selected =
        parseDynamicStrValueFromJsonObject(settings, "address", 2, "src_context->address", "dest_context->address");

    if (destination->dest_addr_selected.status == kDvsEmpty)
    {
        LOGF("JSON Error: %s->address (string field) : The value was empty or invalid", error_path);
        return false;
    }

    if (destination->dest_addr_selected.status != kDvsConstant)
    {
        return true;
    }

    char     *address_value = destination->dest_addr_selected.string;
    char     *slash         = stringChr(address_value, '/');
    ip_addr_t parsed_ip;
    if (slash != NULL)
    {
        ip_addr_t parsed_mask;
        uint8_t   prefix_length;
        const int family = parseIPWithSubnetMaskAndPrefix(address_value, &parsed_ip, &parsed_mask, &prefix_length);
        if ((family != 4 && family != 6) || (family == 6 && prefix_length < 64))
        {
            LOGF("JSON Error: %s->address must use an IPv4 prefix in [0, 32] or an IPv6 prefix in [64, 128]",
                 error_path);
            startupFailureRecord(1);
            return false;
        }
        *slash = '\0';
        addresscontextSetIp(&destination->constant_dest_addr, &parsed_ip);
        if (family == 4)
        {
            destination->outbound_ip_range = prefix_length == 32 ? 0 : (UINT64_C(1) << (32 - prefix_length));
        }
        else
        {
            /* UINT64_MAX represents all 64 host bits, rather than a cardinality. */
            destination->outbound_ip_range = prefix_length == 64 ? UINT64_MAX : (UINT64_C(1) << (128 - prefix_length));
        }
        return true;
    }

    if (ipaddr_aton(address_value, &parsed_ip))
    {
        addresscontextSetIp(&destination->constant_dest_addr, &parsed_ip);
        return true;
    }

    const size_t domain_length = stringLength(address_value);
    if (domain_length == 0 || domain_length > UINT8_MAX)
    {
        LOGF("JSON Error: %s->address domain must contain 1 to %u bytes", error_path, (unsigned) UINT8_MAX);
        return false;
    }
    addresscontextDomainSetConstMem(&destination->constant_dest_addr, address_value, (uint8_t) domain_length);
    return true;
}

static bool parseDestinationPort(tcpconnector_destination_t *destination, const cJSON *settings, const char *error_path)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(settings, "port");
    int64_t      port;
    if (jsonGetIntegerInRange(item, 1, UINT16_MAX, &port))
    {
        destination->dest_port_selected = (dynamic_value_t) {.status = kDvsConstant, .integer = (uint32_t) port};
        addresscontextSetPort(&destination->constant_dest_addr, (uint16_t) port);
        return true;
    }
    if (cJSON_IsString(item))
    {
        destination->dest_port_selected =
            parseDynamicNumericValueFromJsonObject(settings, "port", 2, "src_context->port", "dest_context->port");
        if (destination->dest_port_selected.status != kDvsEmpty)
            return true;
    }

    LOGF("JSON Error: %s->port must be an integer between 1 and 65535, src_context->port or dest_context->port",
         error_path);
    return false;
}

static bool parseDestinations(tcpconnector_tstate_t *state, const cJSON *settings)
{
    tcpconnector_socket_options_t defaults = {
        .option_tcp_no_delay = true,
        .fwmark              = kFwMarkInvalid,
        .domain_strategy     = state->dns_policy.strategy,
    };
    if (! parseSocketOptions(&defaults, settings, "TcpConnector->settings", false))
        return false;

    const cJSON *array = getDestinationArraySettings(settings);
    if (startupFailurePending())
        return false;

    const int count = array == NULL ? 1 : cJSON_GetArraySize(array);
    if (array != NULL && (! cJSON_IsArray(array) || count <= 0))
    {
        LOGF("JSON Error: TcpConnector->settings->addresses (array field) : The value was empty or invalid");
        startupFailureRecord(1);
        return false;
    }
    if (array != NULL && (cJSON_GetObjectItemCaseSensitive(settings, "address") != NULL ||
                          cJSON_GetObjectItemCaseSensitive(settings, "port") != NULL))
    {
        LOGF("JSON Error: TcpConnector->settings : Use either \"address\"/\"port\" or \"addresses\", not both");
        startupFailureRecord(1);
        return false;
    }

    size_t size;
    if (! memoryTryComputeArraySize((size_t) count, sizeof(*state->destinations), &size))
    {
        LOGF("TcpConnector: destination metadata size is not representable");
        return false;
    }

    state->destinations       = memoryAllocateZero(size);
    state->destinations_count = (uint32_t) count;
    const cJSON *entry        = array == NULL ? settings : array->child;
    for (int i = 0; i < count; ++i, entry = entry->next)
    {
        tcpconnector_destination_t *destination = &state->destinations[i];
        char                        path[96]    = "TcpConnector->settings";
        destination->weight                     = 1;
        destination->socket_options             = defaults;
        if (array != NULL)
        {
            snprintf(path, sizeof(path), "TcpConnector->settings->addresses[%d]", i);
            if (! checkJsonIsObjectAndHasChild(entry))
            {
                LOGF("JSON Error: %s (object field) : The value was empty or invalid", path);
                startupFailureRecord(1);
                return false;
            }
            if (! parseDestinationWeight(entry, path, &destination->weight) ||
                ! dnsPolicyParseStrategyOverride(
                    &destination->socket_options.domain_strategy, entry, state->dns_policy.resolve, path) ||
                ! parseSocketOptions(&destination->socket_options, entry, path, true))
                return false;
        }
        if (! parseDestinationAddress(destination, entry, path) || ! parseDestinationPort(destination, entry, path))
            return false;

        state->destinations_weight_total += destination->weight;
    }
    return true;
}

static uint8_t destinationNeeds(dynamic_value_t address, dynamic_value_t port)
{
    if (address.status == kDvsFirstOption || port.status == kDvsFirstOption)
        return kStartupApplication; // Source selectors require an incoming connection.
    return tunnelStartupDestinationNeeds(address.status == kDvsSecondOption, port.status == kDvsSecondOption);
}

tunnel_t *tcpconnectorTunnelCreate(node_t *node)
{
    tunnel_t *t = adapterCreate(node, sizeof(tcpconnector_tstate_t), sizeof(tcpconnector_lstate_t), kAdapterChainEnd);
    if (! t)
    {
        return NULL;
    }

    initializeTunnelCallbacks(t);

    tcpconnector_tstate_t *state    = tunnelGetState(t);
    const cJSON           *settings = node->node_settings_json;

    if (! parseBasicSettings(state, settings) || ! parseDestinations(state, settings) ||
        ! tcpconnectorCreateInternalDomainResolver(t, node))
    {
        tcpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    // A spare must be able to open every possible destination.
    for (uint32_t i = 0; i < state->destinations_count; ++i)
    {
        const tcpconnector_destination_t *dest = &state->destinations[i];
        t->startup.needs |= destinationNeeds(dest->dest_addr_selected, dest->dest_port_selected);
    }

    state->idle_tables = memoryAllocateZero(sizeof(*state->idle_tables) * getWorkersCount());
    return t;
}
