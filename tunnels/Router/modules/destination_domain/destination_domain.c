#include "modules/destination_domain/destination_domain.h"

#include "loggers/network_logger.h"

static bool compileDomainPatterns(router_match_destination_domain_t *condition, const cJSON *value)
{
    const bool array = cJSON_IsArray(value);
    const int  count = array ? cJSON_GetArraySize(value) : 1;
    if (count <= 0)
        return false;

    // Keep GeoSite names separate. Literal matches must short-circuit before
    // any GeoSite work, regardless of the order of tokens in the setting.
    const cJSON *first         = array ? value->child : value;
    const cJSON *item          = first;
    uint32_t     geosite_count = 0;
    for (int i = 0; i < count; ++i, item = item->next)
    {
        const char *text = cJSON_GetStringValue(item);
        if (text == NULL)
            return false;
        if (stringStartsWithIgnoreCase(text, "!geosite:"))
        {
            LOGF("Router: negated GeoSite lists are not supported");
            return false;
        }
        if (stringStartsWithIgnoreCase(text, "geosite:"))
            ++geosite_count;
    }

    const uint32_t patterns_count = (uint32_t) count - geosite_count;
    if (patterns_count > 0)
    {
        condition->patterns = memoryCalloc(patterns_count, sizeof(*condition->patterns));
        if (condition->patterns == NULL)
            return false;
    }
    if (geosite_count > 0)
    {
        condition->geosite_names.items = memoryCalloc(geosite_count, sizeof(*condition->geosite_names.items));
        if (condition->geosite_names.items == NULL)
            return false;
    }

    item = first;
    for (int i = 0; i < count; ++i, item = item->next)
    {
        const char *text = cJSON_GetStringValue(item);
        if (stringStartsWithIgnoreCase(text, "geosite:"))
        {
            condition->geosite_names.items[condition->geosite_names.count++] =
                stringDuplicate(text + sizeof("geosite:") - 1U);
            continue;
        }
        const size_t length = stringLength(text);
        if (length > UINT32_MAX)
            return false;
        condition->patterns[condition->patterns_count++] = domainPatternCompile(text, (uint32_t) length);
    }
    return true;
}

router_field_parse_t routerDestinationDomainParse(router_rule_t *rule, const cJSON *rule_json, uint32_t rule_index)
{
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(rule_json, "destination-domain");
    if (value == NULL)
    {
        rule->destination_domain.present = false;
        return kRouterFieldAbsent;
    }

    if (! compileDomainPatterns(&rule->destination_domain, value))
    {
        LOGF("Router: rule %u has an invalid \"destination-domain\" condition", (unsigned int) rule_index);
        routerDestinationDomainDestroy(rule);
        return kRouterFieldError;
    }

    rule->destination_domain.present = true;
    return kRouterFieldPresent;
}

bool routerDestinationDomainMatch(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    if (! rule->destination_domain.present)
    {
        return true;
    }

    const address_context_t *dest = lineGetDestinationAddressContext(mctx->line);

    // Observed domain metadata can also accompany an IP destination.
    if (dest->domain == NULL || dest->domain_len == 0)
    {
        return false;
    }

    const uint8_t *host     = (const uint8_t *) dest->domain;
    uint32_t       host_len = (uint32_t) dest->domain_len;

    for (uint32_t i = 0; i < rule->destination_domain.patterns_count; ++i)
    {
        if (domainPatternMatches(&rule->destination_domain.patterns[i], host, host_len))
        {
            return true;
        }
    }

    if (rule->destination_domain.geosite_lists_count == 0)
    {
        return false;
    }

    if (! mctx->geosite_host.ready)
    {
        routerGeositeHostCachePrepare(&mctx->geosite_host, host, host_len);
    }

    for (uint32_t i = 0; i < rule->destination_domain.geosite_lists_count; ++i)
    {
        if (routerGeositeCompiledListMatchesPrepared(
                rule->destination_domain.geosite_lists[i], &mctx->geosite_host, &mctx->evaluation_failed))
        {
            return true;
        }

        if (UNLIKELY(mctx->evaluation_failed))
        {
            // a regex engine failure must not be reported as "this list did not match", and no later list may
            // be evaluated for this line
            return false;
        }
    }

    return false;
}

void routerDestinationDomainDestroy(router_rule_t *rule)
{
    router_match_destination_domain_t *condition = &rule->destination_domain;
    domainPatternsDestroy(condition->patterns, condition->patterns_count);
    routerStringListDestroy(&condition->geosite_names);
    memoryFree(condition->geosite_lists);
    *condition = (router_match_destination_domain_t) {0};
}
