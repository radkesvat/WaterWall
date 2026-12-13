#include "structure.h"

#include "loggers/network_logger.h"

#include "modules/attributes/attributes.h"
#include "modules/destination_domain/destination_domain.h"
#include "modules/destination_ip/destination_ip.h"
#include "modules/destination_port/destination_port.h"
#include "modules/line_mark/line_mark.h"
#include "modules/network/network.h"
#include "modules/password/password.h"
#include "modules/protocol/protocol.h"
#include "modules/resolver_dns/resolver_dns.h"
#include "modules/source_ips/source_ips.h"
#include "modules/source_port/source_port.h"
#include "modules/username/username.h"

/*
 * Matcher dispatcher. Each supported rule field is a self-contained module that
 * exposes a uniform parse/match/destroy interface operating on its own slice of
 * router_rule_t. This table is the single place that knows the full set of
 * matchers, mirroring AuthenticationServer's module dispatcher.
 */

typedef router_field_parse_t (*router_matcher_parse_fn)(router_rule_t *rule, const cJSON *rule_json,
                                                        uint32_t rule_index);
typedef bool (*router_matcher_match_fn)(const router_rule_t *rule, router_match_ctx_t *mctx);
typedef void (*router_matcher_destroy_fn)(router_rule_t *rule);

typedef struct router_matcher_s
{
    const char               *name; // the JSON key, also used for logging
    router_matcher_parse_fn   parse;
    router_matcher_match_fn   match;
    router_matcher_destroy_fn destroy;
    bool                      check_before_wait;
} router_matcher_t;

static const router_matcher_t kRouterMatchers[] = {
    {"network", routerNetworkParse, routerNetworkMatch, routerNetworkDestroy, true},
    {"line-mark", routerLineMarkParse, routerLineMarkMatch, routerLineMarkDestroy, true},
    {"source-ips", routerSourceIpsParse, routerSourceIpsMatch, routerSourceIpsDestroy, false},
    {"source-port", routerSourcePortParse, routerSourcePortMatch, routerSourcePortDestroy, true},
    {"protocol", routerProtocolParse, routerProtocolMatch, routerProtocolDestroy, false},
    {"resolver-dns", routerResolverDnsParse, routerResolverDnsMatch, routerResolverDnsDestroy, true},
    {"attributes", routerAttributesParse, routerAttributesMatch, routerAttributesDestroy, false},
    {"destination-ip", routerDestinationIpParse, routerDestinationIpMatch, routerDestinationIpDestroy, false},
    {"destination-domain",
     routerDestinationDomainParse,
     routerDestinationDomainMatch,
     routerDestinationDomainDestroy,
     false},
    {"username", routerUsernameParse, routerUsernameMatch, routerUsernameDestroy, false},
    {"password", routerPasswordParse, routerPasswordMatch, routerPasswordDestroy, false},
    {"destination-port", routerDestinationPortParse, routerDestinationPortMatch, routerDestinationPortDestroy, true},
};

static const char *const kRouterKnownConditionAliases[] = {
    "source-port-range",
    "destination-port-range",
};

enum
{
    kRouterMatchersCount = (int) (sizeof(kRouterMatchers) / sizeof(kRouterMatchers[0])),
    kRouterKnownConditionAliasesCount =
        (int) (sizeof(kRouterKnownConditionAliases) / sizeof(kRouterKnownConditionAliases[0]))
};

_Static_assert(kRouterMatchersCount <= (int) kRouterMaxMatchers, "Increase the per-rule matcher capacity");

bool routerRuleParseConditions(router_rule_t *rule, const cJSON *rule_json, uint32_t rule_index,
                               uint32_t *out_present_count)
{
    uint32_t present    = 0;
    rule->matcher_count = 0;

    for (int i = 0; i < kRouterMatchersCount; ++i)
    {
        switch (kRouterMatchers[i].parse(rule, rule_json, rule_index))
        {
        case kRouterFieldPresent:
            ++present;
            // Each credential matcher checks both fields on the same identity.
            if (kRouterMatchers[i].match == routerPasswordMatch && rule->username.present)
                break;
            rule->matcher_indices[rule->matcher_count++] = (uint8_t) i;
            break;
        case kRouterFieldError:
            *out_present_count = present;
            return false;
        case kRouterFieldAbsent:
        default:
            break;
        }
    }

    *out_present_count = present;
    return true;
}

// Only cheap, infallible facts already available at Init can rule out a wait.
// Keep GeoIP and GeoSite in their normal evaluation order on a settled rule.
bool routerRuleCanWaitForPayload(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    for (uint8_t i = 0; i < rule->matcher_count; ++i)
    {
        const router_matcher_t *matcher = &kRouterMatchers[rule->matcher_indices[i]];
        if (matcher->check_before_wait && ! matcher->match(rule, mctx))
            return false;
    }
    return true;
}

bool routerRuleMatches(const router_rule_t *rule, router_match_ctx_t *mctx)
{
    // A previous rule may have narrowed its own offer before failing a later condition.
    mctx->eligible_networks = mctx->line_state->network_offer;
    for (uint8_t i = 0; i < rule->matcher_count; ++i)
    {
        const router_matcher_t *matcher = &kRouterMatchers[rule->matcher_indices[i]];
        if (! matcher->match(rule, mctx) || UNLIKELY(mctx->evaluation_failed))
            return false;
    }
    return true;
}

void routerRuleDestroyConditions(router_rule_t *rule)
{
    for (int i = 0; i < kRouterMatchersCount; ++i)
    {
        kRouterMatchers[i].destroy(rule);
    }
    rule->matcher_count = 0;
}

bool routerIsKnownConditionKey(const char *key)
{
    for (int i = 0; i < kRouterMatchersCount; ++i)
    {
        if (stringCompare(kRouterMatchers[i].name, key) == 0)
        {
            return true;
        }
    }

    for (int i = 0; i < kRouterKnownConditionAliasesCount; ++i)
    {
        if (stringCompare(kRouterKnownConditionAliases[i], key) == 0)
        {
            return true;
        }
    }

    return false;
}
