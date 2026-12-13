#include "structure.h"

#include "modules/attributes/attributes.h"
#include "modules/protocol/protocol.h"

// Before the first payload there are no observations. After that, a pending
// detector matters only if it can still change this rule's result.
static bool routerRuleNeedsPayload(const router_rule_t *rule, router_match_ctx_t *mctx,
                                   const router_sniff_result_t *sniff)
{
    if (sniff == NULL)
        return rule->protocol.present || rule->attributes.present;

    const bool pending_protocol = (rule->protocol.wanted_flags & sniff->pending_protocols) != 0;
    const bool pending_upgrade  = rule->attributes.present && sniff->pending_upgrade;
    if (! pending_protocol && ! pending_upgrade)
        return false;

    // Both fields are required. A failed Upgrade probe rules out the rule
    // even if a protocol alternative still looks like a partial handshake.
    if (rule->attributes.present && ! pending_upgrade && ! routerAttributesMatch(rule, mctx))
        return false;

    // Protocol values are alternatives. One confirmed value settles the field.
    if (rule->protocol.present && ! routerProtocolMatch(rule, mctx))
        return pending_protocol;
    return pending_upgrade;
}

static router_match_t routerClassifyRules(router_tstate_t *ts, router_match_ctx_t *mctx,
                                          const router_sniff_result_t *sniff)
{
    // A caller can reuse its context for another classification, even after a destination change.
    mctx->geosite_host.ready = false;
    mctx->source_geoip       = (router_geoip_cache_t) {0};
    mctx->destination_geoip  = (router_geoip_cache_t) {0};
    mctx->evaluation_failed  = false;

    for (uint32_t i = 0; i < ts->rules_count; ++i)
    {
        const router_rule_t *rule = &ts->rules[i];
        if (routerRuleNeedsPayload(rule, mctx, sniff))
        {
            if (! routerRuleCanWaitForPayload(rule, mctx))
                continue;
            return (router_match_t) {.result = kRouterClassifyNeedMore};
        }

        if (routerRuleMatches(rule, mctx))
        {
            return (router_match_t) {
                .result            = kRouterClassifyTarget,
                .target            = rule->target_tunnel,
                .eligible_networks = mctx->eligible_networks,
            };
        }

        if (UNLIKELY(mctx->evaluation_failed))
            return (router_match_t) {.result = kRouterClassifyError};
    }

    return (router_match_t) {
        .result            = kRouterClassifyDefault,
        .eligible_networks = mctx->line_state->network_offer,
    };
}

router_match_t routerClassifyDuringInit(router_tstate_t *ts, router_match_ctx_t *mctx)
{
    // Explicit domain sniffing also prepares the destination for the selected branch.
    if (ts->sniffing_modes != 0)
        return (router_match_t) {.result = kRouterClassifyNeedMore};

    return routerClassifyRules(ts, mctx, NULL);
}

router_match_t routerClassify(router_tstate_t *ts, router_match_ctx_t *mctx)
{
    const router_sniff_result_t sniff = routerSniffRun(ts, mctx);
    if (sniff.pending_domain)
        return (router_match_t) {.result = kRouterClassifyNeedMore};

    return routerClassifyRules(ts, mctx, &sniff);
}
