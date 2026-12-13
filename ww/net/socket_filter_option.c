#include "socket_filter_option.h"

#include "loggers/network_logger.h"
#include "utils/json_primitive.h"
#include "wsocket.h"

void socketfilteroptionInit(socket_filter_option_t *sfo)
{
    memoryZero(sfo, sizeof(*sfo));
    sfo->white_list         = vec_ipmask_t_with_capacity(8);
    sfo->black_list         = vec_ipmask_t_with_capacity(8);
    sfo->ports              = vec_listener_port_t_with_capacity(4);
    sfo->balance_group_name = NULL;
    sfo->interface_name     = NULL;
    sfo->fwmark             = -1;
}

static bool parsePortNumber(const cJSON *item, const char *path, const char *key, int index, uint16_t *port)
{
    int64_t value;
    if (! jsonGetIntegerInRange(item, 1, UINT16_MAX, &value))
    {
        if (index >= 0)
        {
            LOGF("JSON Error: %s->%s at index %d must be an integer port in [1, 65535]", path, key, index);
        }
        else
        {
            LOGF("JSON Error: %s->%s must be an integer port in [1, 65535] or a nonempty array of ports", path, key);
        }
        return false;
    }

    *port = (uint16_t) value;
    return true;
}

static void addPortListEntry(socket_filter_option_t *sfo, uint16_t port)
{
    for (isize_t i = 0; i < vec_listener_port_t_size(&sfo->ports); ++i)
    {
        if (*vec_listener_port_t_at(&sfo->ports, i) == port)
        {
            return;
        }
    }

    vec_listener_port_t_push(&sfo->ports, port);
    if (sfo->port_min == 0 || port < sfo->port_min)
    {
        sfo->port_min = port;
    }
    if (port > sfo->port_max)
    {
        sfo->port_max = port;
    }
}

static bool parsePortList(socket_filter_option_t *sfo, const cJSON *ports, const char *path)
{
    if (ports->child == NULL)
    {
        LOGF("JSON Error: %s->port array must contain at least one port", path);
        return false;
    }

    int          index = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, ports)
    {
        uint16_t port;
        if (! parsePortNumber(item, path, "port", index, &port))
        {
            return false;
        }
        addPortListEntry(sfo, port);
        ++index;
    }
    return true;
}

static bool parsePortRange(socket_filter_option_t *sfo, const cJSON *range, const char *path)
{
    if (! cJSON_IsArray(range) || cJSON_GetArraySize(range) != 2)
    {
        LOGF("JSON Error: %s->port-range must contain exactly two ports", path);
        return false;
    }

    if (! parsePortNumber(cJSON_GetArrayItem(range, 0), path, "port-range", 0, &sfo->port_min) ||
        ! parsePortNumber(cJSON_GetArrayItem(range, 1), path, "port-range", 1, &sfo->port_max))
    {
        return false;
    }
    if (sfo->port_min > sfo->port_max)
    {
        LOGF("JSON Error: %s->port-range min port must be lower than or equal to max port", path);
        return false;
    }
    return true;
}

static multiport_backend_t selectMultiportBackend(const socket_filter_option_t *sfo, const cJSON *settings)
{
    if (sfo->port_min == sfo->port_max)
    {
        return kMultiportBackendNone;
    }
    if (vec_listener_port_t_size(&sfo->ports) > 0)
    {
        return kMultiportBackendSockets;
    }

    const char *backend = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(settings, "multiport-backend"));
    if (backend != NULL)
    {
        if (stringCompare(backend, "iptables") == 0)
        {
            return kMultiportBackendIptables;
        }
        if (stringCompare(backend, "socket") == 0)
        {
            return kMultiportBackendSockets;
        }
    }
    return kMultiportBackendDefault;
}

bool socketfilteroptionParsePorts(socket_filter_option_t *sfo, const cJSON *settings, const char *settings_path)
{
    assert(sfo != NULL);
    assert(sfo->port_min == 0 && sfo->port_max == 0 && vec_listener_port_t_size(&sfo->ports) == 0);
    assert(settings_path != NULL);

    const cJSON *port  = cJSON_GetObjectItemCaseSensitive(settings, "port");
    const cJSON *range = cJSON_GetObjectItemCaseSensitive(settings, "port-range");
    if (port != NULL && range != NULL)
    {
        LOGF("JSON Error: %s must specify only one of \"port\" and \"port-range\"", settings_path);
        return false;
    }

    if (range != NULL)
    {
        if (! parsePortRange(sfo, range, settings_path))
        {
            return false;
        }
    }
    else if (cJSON_IsArray(port))
    {
        if (! parsePortList(sfo, port, settings_path))
        {
            return false;
        }
    }
    else
    {
        if (! parsePortNumber(port, settings_path, "port", -1, &sfo->port_min))
        {
            return false;
        }
        sfo->port_max = sfo->port_min;
    }

    sfo->multiport_backend = selectMultiportBackend(sfo, settings);
    return true;
}

static bool parseIpMaskList(vec_ipmask_t *entries, const cJSON *settings, const char *path, const char *key)
{
    const cJSON *list = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (! cJSON_IsArray(list))
        return true;

    const cJSON *item;
    cJSON_ArrayForEach(item, list)
    {
        ipmask_t range;
        if ((item->type & cJSON_StringHasEmbeddedNul) != 0 || ! parseIpOrCidr(cJSON_GetStringValue(item), &range))
        {
            LOGF("JSON Error: %s->%s at index %zu must be a numeric IP or CIDR",
                 path,
                 key,
                 (size_t) vec_ipmask_t_size(entries));
            return false;
        }
        vec_ipmask_t_push(entries, range);
    }
    return true;
}

bool socketfilteroptionParseAcls(vec_ipmask_t *white_list, vec_ipmask_t *black_list, const cJSON *settings,
                                 const char *settings_path)
{
    assert(vec_ipmask_t_size(white_list) == 0 && vec_ipmask_t_size(black_list) == 0);
    return parseIpMaskList(white_list, settings, settings_path, "whitelist") &&
           parseIpMaskList(black_list, settings, settings_path, "blacklist");
}

void socketfilteroptionDeInit(socket_filter_option_t *sfo)
{
    vec_ipmask_t_drop(&sfo->white_list);
    vec_ipmask_t_drop(&sfo->black_list);
    vec_listener_port_t_drop(&sfo->ports);
    if (sfo->balance_group_name != NULL)
    {
        memoryFree(sfo->balance_group_name);
    }
    if (sfo->interface_name != NULL)
    {
        memoryFree(sfo->interface_name);
    }
}
