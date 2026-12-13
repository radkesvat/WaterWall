#include "modules/destination_ip/destination_ip.h"

router_field_parse_t routerDestinationIpParse(router_rule_t *rule, const cJSON *rule_json, uint32_t rule_index)
{
    return routerIpConditionParse(&rule->destination_ip, rule_json, "destination-ip", rule_index);
}

bool routerDestinationIpMatch(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    return routerIpConditionMatch(
        &rule->destination_ip, lineGetDestinationAddressContext(mctx->line), mctx, &mctx->destination_geoip);
}

void routerDestinationIpDestroy(router_rule_t *rule)
{
    routerIpConditionDestroy(&rule->destination_ip);
}
