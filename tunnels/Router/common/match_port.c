#include "structure.h"

#include "loggers/network_logger.h"

static bool routerParsePortNumber(const cJSON *item, uint16_t *out, const char *key)
{
    int64_t val = 0;
    if (! jsonGetIntegerInRange(item, 0, UINT16_MAX, &val))
    {
        LOGF("JSON Error: Router->settings->rules[]->%s : expected a port integer in range 0-65535", key);
        return false;
    }

    *out = (uint16_t) val;
    return true;
}

static bool routerParseExactPort(const cJSON *item, router_port_range_t *out, const char *key)
{
    if (! routerParsePortNumber(item, &out->low, key))
        return false;

    out->high = out->low;
    return true;
}

static bool routerParsePortRange(const cJSON *value, router_port_range_t *out, const char *key)
{
    if (! cJSON_IsArray(value) || cJSON_GetArraySize(value) != 2)
    {
        LOGF("JSON Error: Router->settings->rules[]->%s : expected an array with exactly two port integers", key);
        return false;
    }

    if (! routerParsePortNumber(cJSON_GetArrayItem(value, 0), &out->low, key) ||
        ! routerParsePortNumber(cJSON_GetArrayItem(value, 1), &out->high, key))
        return false;

    if (out->low > out->high)
    {
        LOGF("JSON Error: Router->settings->rules[]->%s : port range start is greater than end", key);
        return false;
    }
    return true;
}

router_field_parse_t routerPortConditionParse(router_match_port_t *field, const cJSON *rule_json, const char *ports_key,
                                              const char *range_key, uint32_t rule_index)
{
    const cJSON *ports = cJSON_GetObjectItemCaseSensitive(rule_json, ports_key);
    const cJSON *range = cJSON_GetObjectItemCaseSensitive(rule_json, range_key);
    if (ports == NULL && range == NULL)
        return kRouterFieldAbsent;

    // Exact ports are singleton ranges. Reserve space for both settings in one array.
    const bool array = cJSON_IsArray(ports);
    const int  count = array ? cJSON_GetArraySize(ports) : (ports != NULL);
    if (array && count <= 0)
    {
        LOGF("JSON Error: Router->settings->rules[]->%s : expected one or more port integers", ports_key);
        return kRouterFieldError;
    }

    field->ranges_count = (uint32_t) count + (range != NULL);
    field->ranges       = memoryAllocateZero(sizeof(*field->ranges) * field->ranges_count);
    if (array)
    {
        uint32_t     index = 0;
        const cJSON *item  = NULL;
        cJSON_ArrayForEach(item, ports)
        {
            if (! routerParseExactPort(item, &field->ranges[index++], ports_key))
                goto fail;
        }
    }
    else if (ports != NULL && ! routerParseExactPort(ports, &field->ranges[0], ports_key))
        goto fail;

    if (range != NULL && ! routerParsePortRange(range, &field->ranges[count], range_key))
        goto fail;

    field->present = true;
    return kRouterFieldPresent;

fail:
    LOGW("Router: rule %u has an invalid \"%s\" or \"%s\" condition", (unsigned int) rule_index, ports_key, range_key);
    routerPortConditionDestroy(field);
    return kRouterFieldError;
}

bool routerPortConditionMatch(const router_match_port_t *field, uint16_t port)
{
    if (! field->present)
        return true;

    for (uint32_t i = 0; i < field->ranges_count; ++i)
    {
        if (port >= field->ranges[i].low && port <= field->ranges[i].high)
            return true;
    }
    return false;
}

void routerPortConditionDestroy(router_match_port_t *field)
{
    memoryFree(field->ranges);
    *field = (router_match_port_t) {0};
}
