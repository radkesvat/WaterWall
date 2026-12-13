#include "structure.h"

#include "loggers/network_logger.h"

static bool routerCompileIpPatterns(router_match_ip_t *field, const router_string_list_t *patterns, const char *key)
{
    uint32_t countries = 0;
    for (uint32_t i = 0; i < patterns->count; ++i)
    {
        if (routerGeoipTokenHasPrefix(patterns->items[i]))
            ++countries;
    }

    if (countries > 0)
        field->geoip_codes = memoryAllocateZero(sizeof(*field->geoip_codes) * countries);
    if (patterns->count > countries)
        field->ranges = memoryAllocateZero(sizeof(*field->ranges) * (patterns->count - countries));

    for (uint32_t i = 0; i < patterns->count; ++i)
    {
        const char *pattern = patterns->items[i];
        if (routerGeoipTokenHasPrefix(pattern))
        {
            if (! routerGeoipCodeParse(pattern, &field->geoip_codes[field->geoip_codes_count], key))
                return false;
            ++field->geoip_codes_count;
        }
        else
        {
            if (! parseIpOrCidr(pattern, &field->ranges[field->ranges_count]))
            {
                LOGF("JSON Error: Router->settings->rules[]->%s : \"%s\" is not a valid IP, CIDR range, geoip:<cc> or "
                     "!geoip:<cc> token",
                     key,
                     pattern);
                return false;
            }
            ++field->ranges_count;
        }
    }
    return true;
}

router_field_parse_t routerIpConditionParse(router_match_ip_t *field, const cJSON *rule_json, const char *key,
                                            uint32_t rule_index)
{
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(rule_json, key);
    if (value == NULL)
        return kRouterFieldAbsent;

    router_string_list_t patterns = {0};
    const bool valid = routerStringListParse(&patterns, value, key) && routerCompileIpPatterns(field, &patterns, key);
    routerStringListDestroy(&patterns);
    if (! valid)
    {
        LOGW("Router: rule %u has an invalid \"%s\" condition", (unsigned int) rule_index, key);
        routerIpConditionDestroy(field);
        return kRouterFieldError;
    }

    field->present = true;
    return kRouterFieldPresent;
}

bool routerIpConditionMatch(const router_match_ip_t *field, const address_context_t *ctx, router_match_ctx_t *mctx,
                            router_geoip_cache_t *cache)
{
    if (! field->present)
        return true;

    const ip_addr_t *ip = addresscontextIsIpType(ctx) ? &ctx->ip_address : NULL;
    ip_addr_t        normalized;
    if (ip != NULL && ip->type == IPADDR_TYPE_V6)
    {
        // Dual-stack listeners can supply ::ffff:a.b.c.d. Keep the original
        // address for explicit IPv6 rules and use IPv4 for IPv4 rules and GeoIP.
        normalized = *ip;
        normalizeIpAddr(&normalized);
        ip = &normalized;
    }

    for (uint32_t i = 0; ip != NULL && i < field->ranges_count; ++i)
    {
        const ipmask_t *range = &field->ranges[i];
        if (range->ip.type == IPADDR_TYPE_V4 && ip->type == IPADDR_TYPE_V4 &&
            checkIPRange4(ip->u_addr.ip4, range->ip.u_addr.ip4, range->mask.u_addr.ip4))
            return true;
        if (range->ip.type == IPADDR_TYPE_V6 && ctx->ip_address.type == IPADDR_TYPE_V6 &&
            checkIPRange6(ctx->ip_address.u_addr.ip6, range->ip.u_addr.ip6, range->mask.u_addr.ip6))
            return true;
    }

    return field->geoip_codes_count != 0 && routerGeoipCodesMatch(field, ip, mctx, cache);
}

void routerIpConditionDestroy(router_match_ip_t *field)
{
    memoryFree(field->ranges);
    memoryFree(field->geoip_codes);
    *field = (router_match_ip_t) {0};
}
