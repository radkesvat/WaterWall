#include "modules/destination_port/destination_port.h"

router_field_parse_t routerDestinationPortParse(router_rule_t *rule, const cJSON *rule_json, uint32_t rule_index)
{
    return routerPortConditionParse(
        &rule->destination_port, rule_json, "destination-port", "destination-port-range", rule_index);
}

bool routerDestinationPortMatch(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    return routerPortConditionMatch(&rule->destination_port, lineGetDestinationAddressContext(mctx->line)->port);
}

void routerDestinationPortDestroy(router_rule_t *rule)
{
    routerPortConditionDestroy(&rule->destination_port);
}
