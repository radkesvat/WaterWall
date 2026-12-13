#include "modules/source_ips/source_ips.h"

router_field_parse_t routerSourceIpsParse(router_rule_t *rule, const cJSON *rule_json, uint32_t rule_index)
{
    return routerIpConditionParse(&rule->source_ips, rule_json, "source-ips", rule_index);
}

bool routerSourceIpsMatch(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    return routerIpConditionMatch(
        &rule->source_ips, lineGetSourceAddressContext(mctx->line), mctx, &mctx->source_geoip);
}

void routerSourceIpsDestroy(router_rule_t *rule)
{
    routerIpConditionDestroy(&rule->source_ips);
}
