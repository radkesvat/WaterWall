#include "structure.h"
#include "tunnel_startup.h"

#include "DomainResolver/interface.h"

#include "loggers/network_logger.h"

static void initializeTunnelCallbacks(tunnel_t *t)
{
    t->onProtocolProgress = udpconnectorProgress;
    t->onLineCleanup      = udpconnectorLinestateDestroy;
    t->fnInitU            = &udpconnectorTunnelUpstreamInit;
    t->fnPayloadU         = &udpconnectorTunnelUpstreamPayload;

    t->onDescribe      = &udpconnectorTunnelDescribe;
    t->onWorkerQuiesce = &udpconnectorTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &udpconnectorTunnelOnWorkerStop;
    t->onDestroy       = &udpconnectorTunnelDestroy;
}

static bool udpconnectorCreateInternalDomainResolver(tunnel_t *t, node_t *node)
{
    udpconnector_tstate_t *ts = tunnelGetState(t);

    if (! domainresolverCreateChild(&ts->domain_resolver, node, &ts->dns_policy))
        return false;

    domainresolverTunnelSetPrepareHook(ts->domain_resolver.instance,
                                       t,
                                       sizeof(udpconnector_domain_resolver_lstate_t),
                                       udpconnectorDomainResolverPrepare,
                                       udpconnectorDomainResolverUserStateDestroy);
    return true;
}

static bool parseBalanceMode(udpconnector_tstate_t *state, const cJSON *settings)
{
    const cJSON *jbalance_mode = cJSON_GetObjectItemCaseSensitive(settings, "balance-mode");

    state->balance_mode = kUdpConnectorBalanceModeConnection;

    if (jbalance_mode == NULL)
    {
        return true;
    }

    if (! cJSON_IsString(jbalance_mode) || jbalance_mode->valuestring == NULL)
    {
        LOGF("JSON Error: UdpConnector->settings->balance-mode (string field) : expected \"connection\" or \"packet\"");
        return false;
    }

    if (stringCompare(jbalance_mode->valuestring, "connection") == 0)
    {
        state->balance_mode = kUdpConnectorBalanceModeConnection;
        return true;
    }

    if (stringCompare(jbalance_mode->valuestring, "packet") == 0)
    {
        state->balance_mode = kUdpConnectorBalanceModePacket;
        return true;
    }

    LOGF("JSON Error: UdpConnector->settings->balance-mode (string field) : expected \"connection\" or \"packet\"");
    return false;
}

static bool parseDestinationWeight(const cJSON *settings, int index, uint32_t *weight)
{
    int64_t value;
    if (jsonGetObjectIntegerInRange(settings, "weight", 1, UINT32_MAX, &value) != kJsonValuePresent)
    {
        LOGF("JSON Error: UdpConnector->settings->addresses[%d]->weight (positive integer field) : The value was empty "
             "or invalid",
             index);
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
        LOGF("JSON Error: UdpConnector->settings : Use one destination array spelling");
        startupFailureRecord(1);
        return NULL;
    }

    if (jaddresses != NULL)
    {
        return jaddresses;
    }

    return jadresses != NULL ? jadresses : jdestinations;
}

static bool parseAddressSettings(dynamic_value_t *dest_addr_selected, address_context_t *constant_dest_addr,
                                 const cJSON *settings, const char *error_path)
{
    *dest_addr_selected =
        parseDynamicStrValueFromJsonObject(settings, "address", 2, "src_context->address", "dest_context->address");

    if (dest_addr_selected->status == kDvsEmpty)
    {
        LOGF("JSON Error: %s->address (string field) : The value was empty or invalid", error_path);
        return false;
    }

    if (dest_addr_selected->status == kDvsConstant)
    {
        ip_addr_t parsed_ip;
        if (ipaddr_aton(dest_addr_selected->string, &parsed_ip))
        {
            addresscontextSetIp(constant_dest_addr, &parsed_ip);
        }
        else
        {
            const size_t domain_length = stringLength(dest_addr_selected->string);
            if (domain_length == 0 || domain_length > UINT8_MAX)
            {
                LOGF("JSON Error: %s->address (string field) : Domain length must be between 1 and 255 bytes",
                     error_path);
                return false;
            }
            addresscontextDomainSetConstMem(constant_dest_addr, dest_addr_selected->string, (uint8_t) domain_length);
        }
    }

    return true;
}

static bool parseRandomPortRange(const char *port_str, dynamic_value_t *dest_port_selected,
                                 address_context_t *constant_dest_addr, uint16_t *random_dest_port_x,
                                 uint16_t *random_dest_port_y, const char *error_path)
{
    const char *start = port_str + 7;
    const char *comma = strchr(start, ',');
    const char *end   = strchr(start, ')');

    if (comma == NULL || end == NULL || comma >= end || end[1] != '\0')
    {
        LOGF("JSON Error: %s->port: Invalid random port format, expected 'random(x,y)'", error_path);
        return false;
    }

    char   x_str[16] = {0};
    size_t x_len     = comma - start;
    if (x_len >= sizeof(x_str))
    {
        LOGF("JSON Error: %s->port: X value too long in random port range", error_path);
        return false;
    }

    memoryCopy(x_str, start, x_len);
    x_str[x_len] = '\0';

    char   y_str[16] = {0};
    size_t y_len     = end - (comma + 1);
    if (y_len >= sizeof(y_str))
    {
        LOGF("JSON Error: %s->port: Y value too long in random port range", error_path);
        return false;
    }

    memoryCopy(y_str, comma + 1, y_len);
    y_str[y_len] = '\0';

    char *x_endptr;
    char *y_endptr;
    long  x_long = strtol(x_str, &x_endptr, 10);
    long  y_long = strtol(y_str, &y_endptr, 10);

    if (*x_endptr != '\0' || *y_endptr != '\0' || x_long <= 0 || x_long > UINT16_MAX || y_long <= 0 ||
        y_long > UINT16_MAX || x_long > y_long)
    {
        LOGF("JSON Error: %s->port: Invalid random port range values or x > y", error_path);
        return false;
    }

    uint16_t x_port = (uint16_t) x_long;
    uint16_t y_port = (uint16_t) y_long;

    addresscontextSetPort(constant_dest_addr, 0);
    dest_port_selected->status = kDvsRandom;
    *random_dest_port_x        = x_port;
    *random_dest_port_y        = y_port;

    LOGD("UdpConnector: Parsed random port range [%u, %u]", x_port, y_port);
    return true;
}

static bool parsePortSource(const char *port_str, dynamic_value_t *dest_port_selected)
{
    if (stringCompare(port_str, "src_context->port") == 0)
    {
        dest_port_selected->status = kDvsFromSource;
        return true;
    }

    if (stringCompare(port_str, "dest_context->port") == 0)
    {
        dest_port_selected->status = kDvsFromDest;
        return true;
    }

    return false;
}

static bool parsePortAsNumber(const char *port_str, dynamic_value_t *dest_port_selected,
                              address_context_t *constant_dest_addr, const char *error_path)
{
    char *endptr;
    long  port_long = strtol(port_str, &endptr, 10);

    if (*endptr != '\0' || port_long <= 0 || port_long > UINT16_MAX)
    {
        LOGF("JSON Error: %s->port: Expected 'random(x,y)' format or valid port number", error_path);
        return false;
    }

    uint16_t port              = (uint16_t) port_long;
    dest_port_selected->status = kDvsConstant;
    addresscontextSetPort(constant_dest_addr, port);
    return true;
}

static bool parsePortStringSettings(const char *port_str, dynamic_value_t *dest_port_selected,
                                    address_context_t *constant_dest_addr, uint16_t *random_dest_port_x,
                                    uint16_t *random_dest_port_y, const char *error_path)
{
    if (stringLength(port_str) < 1)
    {
        LOGF("JSON Error: %s->port (string | int field) : The value was empty or invalid", error_path);
        return false;
    }

    if (parsePortSource(port_str, dest_port_selected))
    {
        return true;
    }

    if (strncmp(port_str, "random(", 7) == 0)
    {
        return parseRandomPortRange(
            port_str, dest_port_selected, constant_dest_addr, random_dest_port_x, random_dest_port_y, error_path);
    }

    return parsePortAsNumber(port_str, dest_port_selected, constant_dest_addr, error_path);
}

static bool parsePortSettings(dynamic_value_t *dest_port_selected, address_context_t *constant_dest_addr,
                              uint16_t *random_dest_port_x, uint16_t *random_dest_port_y, const cJSON *settings,
                              const char *error_path)
{
    const cJSON *jstr = cJSON_GetObjectItemCaseSensitive(settings, "port");

    if (cJSON_IsString(jstr) && (jstr->valuestring != NULL))
    {
        return parsePortStringSettings(jstr->valuestring,
                                       dest_port_selected,
                                       constant_dest_addr,
                                       random_dest_port_x,
                                       random_dest_port_y,
                                       error_path);
    }

    int64_t port;
    if (! jsonGetIntegerInRange(jstr, 1, UINT16_MAX, &port))
    {
        LOGF("JSON Error: %s->port (number field) : expected a valid port number", error_path);
        return false;
    }
    dest_port_selected->status = kDvsConstant;
    addresscontextSetPort(constant_dest_addr, (uint16_t) port);
    return true;
}

static bool parseDestinations(udpconnector_tstate_t *state, const cJSON *settings)
{
    const cJSON *array = getDestinationArraySettings(settings);
    if (startupFailurePending())
        return false;

    const int count = array == NULL ? 1 : cJSON_GetArraySize(array);
    if (array != NULL && (! cJSON_IsArray(array) || count <= 0))
    {
        LOGF("JSON Error: UdpConnector->settings->addresses (array field) : The value was empty or invalid");
        startupFailureRecord(1);
        return false;
    }
    if (array != NULL && (cJSON_GetObjectItemCaseSensitive(settings, "address") != NULL ||
                          cJSON_GetObjectItemCaseSensitive(settings, "port") != NULL))
    {
        LOGF("JSON Error: UdpConnector->settings : Use either \"address\"/\"port\" or \"addresses\", not both");
        startupFailureRecord(1);
        return false;
    }

    size_t size;
    if (! memoryTryComputeArraySize((size_t) count, sizeof(*state->destinations), &size))
    {
        LOGF("UdpConnector: destination metadata size is not representable");
        return false;
    }

    state->destinations       = memoryAllocateZero(size);
    state->destinations_count = (uint32_t) count;
    const cJSON *entry        = array == NULL ? settings : array->child;
    for (int i = 0; i < count; ++i, entry = entry->next)
    {
        udpconnector_destination_t *destination = &state->destinations[i];
        char                        path[96]    = "UdpConnector->settings";
        destination->weight                     = 1;
        if (array != NULL)
        {
            snprintf(path, sizeof(path), "UdpConnector->settings->addresses[%d]", i);
            if (! cJSON_IsObject(entry) || entry->child == NULL)
            {
                LOGF("JSON Error: %s (object field) : The value was empty or invalid", path);
                startupFailureRecord(1);
                return false;
            }
            if (cJSON_HasObjectItem(entry, "domain-strategy") || cJSON_HasObjectItem(entry, "resolve-domains"))
            {
                LOGF("JSON Error: %s no longer accepts domain-strategy or resolve-domains; configure dns-behaviour "
                     "on the node",
                     path);
                return false;
            }
            if (! parseDestinationWeight(entry, i, &destination->weight))
                return false;
        }
        if (! parseAddressSettings(&destination->dest_addr_selected, &destination->constant_dest_addr, entry, path) ||
            ! parsePortSettings(&destination->dest_port_selected,
                                &destination->constant_dest_addr,
                                &destination->random_dest_port_x,
                                &destination->random_dest_port_y,
                                entry,
                                path))
            return false;

        // Both count and each weight fit uint32_t, so the sum and
        // every surviving subset fit uint64_t.
        state->destinations_weight_total += destination->weight;
    }
    return true;
}

tunnel_t *udpconnectorTunnelCreate(node_t *node)
{
    tunnel_t *t = adapterCreate(node, sizeof(udpconnector_tstate_t), sizeof(udpconnector_lstate_t), kAdapterChainEnd);
    if (! t)
    {
        return NULL;
    }

    initializeTunnelCallbacks(t);

    const cJSON           *settings = node->node_settings_json;
    udpconnector_tstate_t *state    = tunnelGetState(t);

    if (! (cJSON_IsObject(settings) && settings->child != NULL))
    {
        LOGF("JSON Error: UdpConnector->settings (object field) : The object was empty or invalid");
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    const dns_policy_defaults_t dns_defaults = {
        .resolve          = true,
        .strategy         = GSTATE.domain_strategy,
        .core_strategy    = GSTATE.domain_strategy,
        .require_dns_next = true,
    };
    if (! dnsPolicyParseSettings(&state->dns_policy, settings, &dns_defaults, "UdpConnector->settings"))
    {
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    getIntFromJsonObjectOrDefault(&(state->fwmark), settings, "fwmark", -1);
    if (! getPositiveIntFromJsonObjectOrBoolDefault(&state->send_buffer_size,
                                                    settings,
                                                    "large-send-buffer",
                                                    kDefaultLargeSocketBufferSize,
                                                    kDefaultLargeSocketBufferSize))
    {
        LOGF("JSON Error: UdpConnector->settings->large-send-buffer (boolean-or-positive-integer field) : The value "
             "was empty or invalid");
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    if (! getPositiveIntFromJsonObjectOrBoolDefault(&state->recv_buffer_size,
                                                    settings,
                                                    "large-recv-buffer",
                                                    kDefaultLargeSocketBufferSize,
                                                    kDefaultLargeSocketBufferSize))
    {
        LOGF("JSON Error: UdpConnector->settings->large-recv-buffer (boolean-or-positive-integer field) : The value "
             "was empty or invalid");
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    getStringFromJsonObject(&(state->interface_name), settings, "interface");
    getStringFromJsonObject(&(state->source_ip), settings, "source-ip");
    if (! parseBalanceMode(state, settings))
    {
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    if (state->source_ip != NULL && ! addressIsIp(state->source_ip))
    {
        LOGF("JSON Error: UdpConnector->settings->source-ip (string field) : The value must be a valid IP address");
        memoryFree(state->source_ip);
        state->source_ip = NULL;
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (! parseDestinations(state, settings) || ! udpconnectorCreateInternalDomainResolver(t, node))
    {
        udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    // A reliable stream can pre-open a UDP carrier. A random port is local to this connector.
    for (uint32_t i = 0; i < state->destinations_count; ++i)
    {
        const udpconnector_destination_t *dest    = &state->destinations[i];
        const uint32_t                    address = dest->dest_addr_selected.status;
        const uint32_t                    port    = dest->dest_port_selected.status;
        if (address == kDvsFromSource || port == kDvsFromSource)
            t->startup.needs |= kStartupApplication;
        t->startup.needs |= tunnelStartupDestinationNeeds(address == kDvsFromDest, port == kDvsFromDest);
    }

    state->workers = memoryAllocateZero(sizeof(*state->workers) * getWorkersCount());
    return t;
}
