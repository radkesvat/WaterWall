#include "modules/source_port/source_port.h"

router_field_parse_t routerSourcePortParse(router_rule_t *rule, const cJSON *rule_json, uint32_t rule_index)
{
    return routerPortConditionParse(&rule->source_port, rule_json, "source-port", "source-port-range", rule_index);
}

bool routerSourcePortMatch(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    // The source port is the inbound listener port, including on multiport listeners.
    return routerPortConditionMatch(&rule->source_port, lineGetSourceAddressContext(mctx->line)->port);
}

void routerSourcePortDestroy(router_rule_t *rule)
{
    routerPortConditionDestroy(&rule->source_port);
}
