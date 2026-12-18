/*
 * Covers: router evaluation failure; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseClassificationStopsAtEvaluationError, caseUndecidedLineIsClosedSafely,
 * caseHealthyGeoipStillRoutes, caseInitMetadataErrorBeforeProtocol, caseGeoipLookupOutcome,
 * caseNoEligibleAddress, caseGeoipLookupCache, caseNumericShortCircuit, caseTokenOrAndRuleOrdering,
 * caseGeoipRecordStructure
 * CTest: waterwall.router_evaluation_failure_unit
 */
/*
 * Router runtime evaluation-error propagation.
 *
 * A MaxMind lookup failure or a regex engine failure means Router could not establish the facts a rule asks
 * about. That is not "the rule did not match": falling through would silently route the connection somewhere the
 * operator never approved. Classification must stop at the first evaluation error, and a payload-dependent undecided
 * line must be closed toward the previous side only because its selected branch has not been initialized yet.
 */
#include "Router/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

#include <stdarg.h>

// ---------------------------------------------------------------------------
// MaxMind / regex injection
// ---------------------------------------------------------------------------

typedef enum router_injection_e
{
    kInjectNothing = 0,
    kInjectLookupError,
    kInjectGetValueError,
    kInjectBadIsoCode,
    kInjectBadIsoSize,
    kInjectBadIsoLetters,
    kInjectNoEntry,
    kInjectNoCountry,
    kInjectNoCountryPath,
    kInjectRegisteredCountry,
    kInjectBadRegisteredCountry,
    kInjectIpv6InIpv4Database,
    kInjectRegexError
} router_injection_t;

static router_injection_t g_injection = kInjectNothing;
static uint32_t           g_lookup_calls;
static uint32_t           g_value_calls;
static const char        *g_record;
static uint32_t           g_record_size;

MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *const mmdb, const struct sockaddr *const sockaddr,
                                                 int *const mmdb_error);
int                  __wrap_MMDB_get_value(MMDB_entry_s *const start, MMDB_entry_data_s *const entry_data, ...);
int __wrap_cregex_match_opt(const cregex *re, const char *input, const char *input_end, struct cregex_match_opt opt);
int __real_cregex_match_opt(const cregex *re, const char *input, const char *input_end, struct cregex_match_opt opt);

MMDB_lookup_result_s __wrap_MMDB_lookup_sockaddr(const MMDB_s *const mmdb, const struct sockaddr *const sockaddr,
                                                 int *const mmdb_error)
{
    discard mmdb;
    ++g_lookup_calls;

    MMDB_lookup_result_s result;
    memoryZero(&result, sizeof(result));

    if (g_injection == kInjectLookupError)
    {
        *mmdb_error = MMDB_INVALID_DATA_ERROR;
        return result;
    }
    if (g_injection == kInjectIpv6InIpv4Database && sockaddr->sa_family == AF_INET6)
    {
        *mmdb_error = MMDB_IPV6_LOOKUP_IN_IPV4_DATABASE_ERROR;
        return result;
    }

    // Return a record unless the case is exercising a valid IP without a database entry.
    *mmdb_error         = MMDB_SUCCESS;
    result.found_entry  = g_injection != kInjectNoEntry;
    result.entry.mmdb   = mmdb;
    result.entry.offset = 0;
    return result;
}

int __wrap_MMDB_get_value(MMDB_entry_s *const start, MMDB_entry_data_s *const entry_data, ...)
{
    discard start;
    ++g_value_calls;
    va_list args;
    va_start(args, entry_data);
    if (g_record != NULL)
    {
        // Decode small MMDB records with the real library: path mismatch means
        // either an absent key or a wrong container type, depending on the bytes.
        const MMDB_s database = {.data_section = (const uint8_t *) g_record, .data_section_size = g_record_size};
        MMDB_entry_s entry    = {.mmdb = &database, .offset = 0};
        const int    status   = MMDB_vget_value(&entry, entry_data, args);
        va_end(args);
        return status;
    }
    const char *map_name   = va_arg(args, const char *);
    const char *field_name = map_name != NULL ? va_arg(args, const char *) : NULL;
    va_end(args);
    memoryZero(entry_data, sizeof(*entry_data));

    if (map_name == NULL)
    {
        entry_data->has_data = true;
        entry_data->type     = MMDB_DATA_TYPE_MAP;
        return MMDB_SUCCESS;
    }

    if (g_injection == kInjectNoCountryPath ||
        ((g_injection == kInjectRegisteredCountry || g_injection == kInjectBadRegisteredCountry) &&
         stringCompare(map_name, "country") == 0))
        return MMDB_LOOKUP_PATH_DOES_NOT_MATCH_DATA_ERROR;
    if (g_injection == kInjectNoCountry)
        return MMDB_SUCCESS;

    if (g_injection == kInjectGetValueError || g_injection == kInjectBadRegisteredCountry)
    {
        return MMDB_INVALID_DATA_ERROR;
    }

    if (field_name == NULL)
    {
        entry_data->has_data = true;
        entry_data->type     = MMDB_DATA_TYPE_MAP;
        return MMDB_SUCCESS;
    }

    if (g_injection == kInjectBadIsoCode)
    {
        memoryZero(entry_data, sizeof(*entry_data));
        entry_data->has_data = true;
        // A country map whose iso_code is neither a string nor two bytes long is a corrupt database entry that one
        // peer address can select, so it must not be able to take the process down.
        entry_data->type      = MMDB_DATA_TYPE_UINT32;
        entry_data->data_size = 4;
        return MMDB_SUCCESS;
    }

    memoryZero(entry_data, sizeof(*entry_data));
    entry_data->has_data    = true;
    entry_data->type        = MMDB_DATA_TYPE_UTF8_STRING;
    entry_data->data_size   = 2;
    entry_data->utf8_string = "ir";
    if (g_injection == kInjectBadIsoSize)
    {
        entry_data->data_size   = 3;
        entry_data->utf8_string = "ira";
    }
    if (g_injection == kInjectBadIsoLetters)
        entry_data->utf8_string = "1r";
    return MMDB_SUCCESS;
}

int __wrap_cregex_match_opt(const cregex *re, const char *input, const char *input_end, struct cregex_match_opt opt)
{
    if (g_injection == kInjectRegexError)
    {
        return CREG_MATCHERROR;
    }
    return __real_cregex_match_opt(re, input, input_end, opt);
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

enum
{
    kTestLargeBufferSize = 4096
};

typedef struct router_fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *router;
    tunnel_t        *next;
    tunnel_t        *rule_target;

    router_rule_t                  rules[2];
    router_geosite_compiled_list_t geosite_list;
    cregex                         regex_slot[1];
} router_fixture_t;

static void fixtureSetup(router_fixture_t *fixture)
{
    g_lookup_calls = 0;
    g_value_calls  = 0;
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    memoryZero(fixture->rules, sizeof(fixture->rules));
    memoryZero(&fixture->geosite_list, sizeof(fixture->geosite_list));
    memoryZero(fixture->regex_slot, sizeof(fixture->regex_slot));

    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev   = twfCreatePrevTunnel(&fixture->trace);
    fixture->router = tunnelCreate(NULL, sizeof(router_tstate_t), sizeof(router_lstate_t));
    twfRequire(fixture->router != NULL, "failed to create the Router tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

    // A distinct fake branch, so a rule target being selected by mistake is visible instead of looking like the
    // default route.
    fixture->rule_target = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->router);
    tunnelBind(fixture->router, fixture->next);
    tunnelBindDown(fixture->router, fixture->rule_target);
    tunnel_t *nodes[] = {fixture->prev, fixture->router, fixture->next, fixture->rule_target};
    fixture->chain    = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);

    fixture->router->fnInitU    = &routerTunnelUpStreamInit;
    fixture->router->fnPayloadU = &routerTunnelUpStreamPayload;
    fixture->router->fnFinU     = &routerTunnelUpStreamFinish;

    router_tstate_t *ts = tunnelGetState(fixture->router);
    ts->rules           = fixture->rules;
    ts->rules_count     = 2;
    ts->geoip_db_opened = true; // every MaxMind entry point is wrapped, so no real database is needed

    // rule 0 is the one that fails to evaluate, rule 1 is an unconditional catch-all that must never be reached.
    fixture->rules[1].target_tunnel = fixture->rule_target;
}

static void parseFixtureRule(router_rule_t *rule, const char *text, tunnel_t *target)
{
    cJSON   *json = cJSON_Parse(text);
    uint32_t present;
    twfRequire(json != NULL && routerRuleParseConditions(rule, json, 0, &present) && present > 0,
               "failed to compile Router fixture rule");
    cJSON_Delete(json);
    rule->target_tunnel = target;
}

static void useGeoipRule(router_fixture_t *fixture, bool source, bool negated)
{
    const char    *json = source ? "{\"source-ips\":\"geoip:ir\"}" : "{\"destination-ip\":\"geoip:ir\"}";
    router_rule_t *rule = &fixture->rules[0];
    parseFixtureRule(rule, json, fixture->rule_target);
    router_match_ip_t *field      = source ? &rule->source_ips : &rule->destination_ip;
    field->geoip_codes[0].negated = negated;
}

static void useGeositeRule(router_fixture_t *fixture)
{
    fixture->geosite_list.name                 = (char *) (uintptr_t) "test-list";
    fixture->geosite_list.regex_patterns       = fixture->regex_slot;
    fixture->geosite_list.regex_patterns_count = 1;

    router_rule_t *rule = &fixture->rules[0];
    parseFixtureRule(rule, "{\"destination-domain\":\"geosite:test-list\"}", fixture->rule_target);
    rule->destination_domain.geosite_lists       = memoryAllocate(sizeof(*rule->destination_domain.geosite_lists));
    rule->destination_domain.geosite_lists[0]    = &fixture->geosite_list;
    rule->destination_domain.geosite_lists_count = 1;
}

static void fixtureTeardown(router_fixture_t *fixture)
{
    routerRuleDestroyConditions(&fixture->rules[0]);
    routerRuleDestroyConditions(&fixture->rules[1]);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->router);
    tunnelDestroy(fixture->next);
    tunnelDestroy(fixture->rule_target);
    twfWorkerEnvTeardown(&fixture->env);
}

static line_t *makeIpv4Line(router_fixture_t *fixture)
{
    line_t *l = twfObservedLine(fixture->prev);

    address_context_t *dest = &l->routing_context.dest_ctx;
    dest->type_ip           = true;
    dest->proto_tcp         = true;
    dest->ip_address.type   = IPADDR_TYPE_V4;
    // 203.0.113.7, a documentation address; the lookup itself is wrapped anyway.
    dest->ip_address.u_addr.ip4.addr = htonl(0xCB007107U);
    twfRequire(addresscontextSetIpAddress(&l->routing_context.src_ctx, "192.0.2.1"), "failed to set source IP");
    return l;
}

static line_t *makeDomainLine(router_fixture_t *fixture, const char *domain)
{
    line_t *l = twfObservedLine(fixture->prev);
    addresscontextDomainSetByString(&l->routing_context.dest_ctx, domain);
    l->routing_context.dest_ctx.proto_tcp = true;
    return l;
}

static void releaseTestLine(router_fixture_t *fixture, line_t *line)
{
    if (lineIsAlive(line))
        tunnelCloseFrom(fixture->prev, line, NULL);
    twfReleaseObservedLine(line);
}

static router_match_t classify(router_fixture_t *fixture, line_t *l)
{
    router_tstate_t *ts = tunnelGetState(fixture->router);
    router_lstate_t *ls = lineGetState(l, fixture->router);

    static const uint8_t kProbe[] = {'h', 'i'};

    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = l,
        .line_state   = ls,
        .payload      = kProbe,
        .payload_len  = (uint32_t) sizeof(kProbe),
    };

    router_match_t match = routerClassify(ts, &mctx);
    twfRequire(mctx.evaluation_failed == (match.result == kRouterClassifyError),
               "the evaluation-error flag and the classification result disagree");
    return match;
}

// ---------------------------------------------------------------------------
// cases
// ---------------------------------------------------------------------------

static void caseClassificationStopsAtEvaluationError(router_injection_t injection, bool geosite, bool negated,
                                                     bool source, const char *case_name)
{
    twfSetCase(case_name);

    router_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = NULL;
    if (geosite)
    {
        useGeositeRule(&fixture);
        l = makeDomainLine(&fixture, "example.com");
    }
    else
    {
        useGeoipRule(&fixture, source, negated);
        l = makeIpv4Line(&fixture);
    }

    routerLinestateInitialize(lineGetState(l, fixture.router), lineGetDestinationAddressContext(l));

    g_injection          = injection;
    router_match_t match = classify(&fixture, l);
    g_injection          = kInjectNothing;

    twfRequireEqualU32((uint32_t) match.result,
                       (uint32_t) kRouterClassifyError,
                       "a runtime evaluation error did not surface as kRouterClassifyError");
    twfRequire(match.target == NULL, "an evaluation error still selected a rule target");

    // Also prove that failure cannot select the default when there is no later rule.
    router_tstate_t *ts = tunnelGetState(fixture.router);
    ts->rules_count     = 1;
    g_injection         = injection;
    match               = classify(&fixture, l);
    g_injection         = kInjectNothing;
    twfRequire(match.result == kRouterClassifyError && match.target == NULL, "an evaluation error selected default");

    routerLinestateDestroy(l, lineGetState(l, fixture.router));
    releaseTestLine(&fixture, l);
    fixtureTeardown(&fixture);
}

static void caseUndecidedLineIsClosedSafely(bool negated)
{
    twfSetCase("an undecided line closes toward the previous side only");

    router_fixture_t fixture;
    fixtureSetup(&fixture);
    useGeoipRule(&fixture, false, negated);

    /* Root sniffing deliberately makes this configuration payload-dependent.
     * Metadata-only GeoIP rules now commit during Init, while this fixture must
     * exercise an evaluation error before a branch becomes reachable. */
    router_tstate_t *ts = tunnelGetState(fixture.router);
    ts->sniffing_modes  = kRouterSniffHttp1;

    line_t        *l              = makeIpv4Line(&fixture);
    const uint32_t refc_at_start  = twfLineRefCount(l);
    const uint32_t recycled_start = twfRecycleCount();

    tunnelNextUpStreamInit(fixture.prev, l);
    twfRequireEqualU32(fixture.trace.next_init, 0, "Router opened a branch before it decided on a route");

    sbuf_t *payload = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(payload, 4);
    memorySet(sbufGetMutablePtr(payload), 0x41, 4);

    g_injection = kInjectLookupError;
    tunnelNextUpStreamPayload(fixture.prev, l, payload);
    g_injection = kInjectNothing;

    twfRequireEqualText(fixture.trace.seq, "f", "the undecided line did not close exactly the previous side");
    twfRequireEqualU32(fixture.trace.next_init, 0, "the default branch received Init after an evaluation error");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the pending payload was routed after an evaluation error");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "the default branch received Finish it never opened");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "the previous side was not finished exactly once");
    twfRequireEqualU32(twfRecycleCount() - recycled_start, 1, "the pending payload was not recycled exactly once");
    twfRequireLineStateZeroed(l, fixture.router, "the undecided Router line state was not zeroed");
    twfRequireEqualU32(twfLineRefCount(l), refc_at_start - 1, "the owner reference survived failure");

    releaseTestLine(&fixture, l);

    // A second line must still be routed once the database behaves again.
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    line_t *sibling = makeIpv4Line(&fixture);
    tunnelNextUpStreamInit(fixture.prev, sibling);

    sbuf_t *sibling_payload = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(sibling_payload, 4);
    memorySet(sbufGetMutablePtr(sibling_payload), 0x42, 4);
    tunnelNextUpStreamPayload(fixture.prev, sibling, sibling_payload);

    twfRequireEqualU32(fixture.trace.prev_finish, 0, "the sibling line was closed even though nothing failed");
    twfRequireEqualU32(fixture.trace.next_init, 1, "the sibling line did not open a branch");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "the sibling line did not replay its buffered payload");

    tunnelCloseFrom(fixture.prev, sibling, NULL);
    twfRequireLineStateZeroed(sibling, fixture.router, "the sibling Router line state was not zeroed");
    releaseTestLine(&fixture, sibling);

    fixtureTeardown(&fixture);
}

static void caseHealthyGeoipStillRoutes(void)
{
    twfSetCase("a successful geoip match still selects its rule target");

    router_fixture_t fixture;
    fixtureSetup(&fixture);
    useGeoipRule(&fixture, false, false);

    line_t *l = makeIpv4Line(&fixture);
    routerLinestateInitialize(lineGetState(l, fixture.router), lineGetDestinationAddressContext(l));

    router_match_t match = classify(&fixture, l);

    twfRequireEqualU32((uint32_t) match.result,
                       (uint32_t) kRouterClassifyTarget,
                       "a healthy geoip lookup did not select the rule target");
    twfRequire(match.target == fixture.rule_target, "a healthy geoip lookup selected the wrong target");

    routerLinestateDestroy(l, lineGetState(l, fixture.router));
    releaseTestLine(&fixture, l);
    fixtureTeardown(&fixture);
}

static void caseInitMetadataErrorBeforeProtocol(bool negated)
{
    twfSetCase("metadata evaluation error closes before a later protocol rule");
    router_fixture_t fixture;
    fixtureSetup(&fixture);
    useGeoipRule(&fixture, false, negated);
    parseFixtureRule(&fixture.rules[1], "{\"protocol\":\"tls\"}", fixture.rule_target);
    router_tstate_t *ts  = tunnelGetState(fixture.router);
    ts->needed_protocols = kAddressContextProtocolTls;

    line_t        *line               = makeIpv4Line(&fixture);
    const uint32_t initial_references = twfLineRefCount(line);
    g_injection                       = kInjectLookupError;
    tunnelNextUpStreamInit(fixture.prev, line);
    g_injection = kInjectNothing;
    twfRequireEqualText(fixture.trace.seq, "f", "Init metadata failure did not finish only the previous side");
    twfRequireEqualU32(fixture.trace.next_init, 0, "Init metadata failure opened an outgoing branch");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "Init metadata failure finished an unopened branch");
    twfRequireLineStateZeroed(line, fixture.router, "Init metadata failure left Router state alive");
    twfRequireEqualU32(twfLineRefCount(line), initial_references - 1, "Init metadata failure leaked a line reference");
    releaseTestLine(&fixture, line);
    fixtureTeardown(&fixture);
}

static void caseGeoipLookupOutcome(router_injection_t injection, bool negated, bool source, uint32_t value_reads,
                                   const char *case_name)
{
    twfSetCase(case_name);
    router_fixture_t fixture;
    fixtureSetup(&fixture);
    useGeoipRule(&fixture, source, negated);
    router_tstate_t *ts = tunnelGetState(fixture.router);
    ts->rules_count     = 1;
    line_t *line        = makeIpv4Line(&fixture);
    routerLinestateInitialize(lineGetState(line, fixture.router), lineGetDestinationAddressContext(line));
    if (injection == kInjectIpv6InIpv4Database)
    {
        address_context_t *ctx = source ? &line->routing_context.src_ctx : &line->routing_context.dest_ctx;
        twfRequire(addresscontextSetIpAddress(ctx, "2001:db8::1"), "failed to set IPv6 address");
    }

    g_injection              = injection;
    router_match_t     match = classify(&fixture, line);
    router_match_ctx_t mctx  = {.router_state = ts, .line = line, .line_state = lineGetState(line, fixture.router)};
    router_match_t     init_match = routerClassifyDuringInit(ts, &mctx);
    g_injection                   = kInjectNothing;
    const bool has_country        = injection == kInjectRegisteredCountry;
    const bool expected           = has_country != negated; // The wrapped country, when present, is IR.
    twfRequire(match.result == (expected ? kRouterClassifyTarget : kRouterClassifyDefault),
               "ordinary GeoIP outcome did not apply token negation");
    twfRequire(match.target == (expected ? fixture.rule_target : NULL), "ordinary GeoIP selected the wrong target");
    twfRequire(init_match.result == match.result && init_match.target == match.target && ! mctx.evaluation_failed,
               "Init and deferred classification disagree about an ordinary GeoIP outcome");
    twfRequireEqualU32(g_lookup_calls, 2, "a field performed more than one country lookup per evaluation");
    twfRequireEqualU32(g_value_calls, value_reads * 2, "country lookup did not preserve fallback order");
    routerLinestateDestroy(line, lineGetState(line, fixture.router));
    releaseTestLine(&fixture, line);
    fixtureTeardown(&fixture);
}

static void caseNoEligibleAddress(void)
{
    twfSetCase("missing, domain-only and unsupported addresses cannot match negative countries");
    router_fixture_t fixture;
    fixtureSetup(&fixture);
    router_tstate_t    *ts    = tunnelGetState(fixture.router);
    address_context_t   ctx   = {0};
    router_geoip_code_t code  = {.code = "IR"};
    router_match_ip_t   field = {.present = true, .geoip_codes = &code, .geoip_codes_count = 1};
    for (unsigned kind = 0; kind < 3; ++kind)
    {
        if (kind == 1)
            addresscontextDomainSetByString(&ctx, "example.com");
        if (kind == 2)
        {
            addresscontextReset(&ctx);
            ctx.type_ip         = true;
            ctx.ip_address.type = IPADDR_TYPE_ANY;
        }
        for (unsigned negated = 0; negated < 2; ++negated)
        {
            code.negated            = negated != 0;
            router_match_ctx_t mctx = {.router_state = ts};
            g_injection             = kInjectLookupError;
            bool matched            = routerIpConditionMatch(&field, &ctx, &mctx, &mctx.source_geoip);
            g_injection             = kInjectNothing;
            twfRequire(! matched && ! mctx.evaluation_failed,
                       "ineligible address became a country match or evaluation failure");
        }
    }
    twfRequireEqualU32(g_lookup_calls, 0, "ineligible address reached MaxMind");
    addresscontextReset(&ctx);
    fixtureTeardown(&fixture);
}

static void caseGeoipLookupCache(void)
{
    twfSetCase("GeoIP looks up each endpoint once per classification, including no-country results");
    router_fixture_t fixture;
    fixtureSetup(&fixture);
    const char *rules[] = {
        "{\"source-ips\":\"!geoip:de\",\"destination-ip\":\"geoip:de\"}",
        "{\"source-ips\":\"!geoip:de\",\"destination-ip\":\"!geoip:de\"}",
    };
    for (uint32_t i = 0; i < 2; ++i)
    {
        cJSON   *json    = cJSON_Parse(rules[i]);
        uint32_t present = 0;
        twfRequire(json != NULL && routerRuleParseConditions(&fixture.rules[i], json, i, &present) && present == 2,
                   "failed to parse repeated GeoIP fields");
        cJSON_Delete(json);
    }
    fixture.rules[0].target_tunnel = fixture.next;
    line_t *line                   = makeIpv4Line(&fixture);
    twfRequire(addresscontextSetIpAddress(&line->routing_context.src_ctx, "::ffff:192.0.2.1"),
               "failed to set mapped source IP");
    twfRequire(addresscontextSetIpAddressPortProtocol(
                   &line->routing_context.dest_ctx, "::ffff:203.0.113.7", 443, IP_PROTO_TCP),
               "failed to set mapped destination IP");
    routerLinestateInitialize(lineGetState(line, fixture.router), lineGetDestinationAddressContext(line));

    g_injection          = kInjectIpv6InIpv4Database;
    router_match_t match = classify(&fixture, line);
    twfRequire(match.target == fixture.rule_target, "wrong branch after checking both countries");
    twfRequireEqualU32(g_lookup_calls, 2, "repeated country rules did not share lookups per endpoint");
    twfRequireEqualU32(g_value_calls, 2, "mapped peers did not reach IPv4 country records");

    g_injection = kInjectNoEntry;
    match       = classify(&fixture, line);
    g_injection = kInjectNothing;
    twfRequire(match.target == fixture.rule_target, "wrong branch when both addresses have no country");
    twfRequireEqualU32(g_lookup_calls, 4, "no-country lookups were repeated or shared across classifications");
    twfRequireEqualU32(g_value_calls, 2, "missing country record triggered an ISO code lookup");

    routerLinestateDestroy(line, lineGetState(line, fixture.router));
    releaseTestLine(&fixture, line);
    fixtureTeardown(&fixture);
}

static void caseNumericShortCircuit(void)
{
    twfSetCase("numeric matches skip GeoIP in mixed negative fields");
    router_fixture_t fixture;
    fixtureSetup(&fixture);
    cJSON   *json    = cJSON_Parse("{\"source-ips\":[\"192.0.2.0/24\",\"!geoip:ir\"],"
                                   "\"destination-ip\":[\"203.0.113.0/24\",\"!geoip:ir\"]}");
    uint32_t present = 0;
    twfRequire(json != NULL && routerRuleParseConditions(&fixture.rules[0], json, 0, &present) && present == 2,
               "failed to parse mixed negative/numeric fields");
    fixture.rules[0].target_tunnel = fixture.rule_target;
    cJSON_Delete(json);
    line_t *line = makeIpv4Line(&fixture);
    routerLinestateInitialize(lineGetState(line, fixture.router), lineGetDestinationAddressContext(line));
    g_injection          = kInjectLookupError;
    router_match_t match = classify(&fixture, line);
    twfRequire(match.result == kRouterClassifyTarget && match.target == fixture.rule_target,
               "numeric matches failed under an injected GeoIP error");
    twfRequireEqualU32(g_lookup_calls, 0, "numeric match performed a GeoIP lookup");
    twfRequire(addresscontextSetIpAddress(&line->routing_context.dest_ctx, "198.51.100.7"), "failed to change IP");
    match       = classify(&fixture, line);
    g_injection = kInjectNothing;
    twfRequire(match.result == kRouterClassifyError && match.target == NULL,
               "numeric miss did not propagate the negative GeoIP evaluation error");
    twfRequireEqualU32(g_lookup_calls, 1, "numeric miss did not perform exactly one GeoIP lookup");
    routerLinestateDestroy(line, lineGetState(line, fixture.router));
    releaseTestLine(&fixture, line);
    fixtureTeardown(&fixture);
}

static void caseTokenOrAndRuleOrdering(void)
{
    twfSetCase("GeoIP token OR, field AND and first-match ordering");
    router_fixture_t fixture;
    fixtureSetup(&fixture);
    parseFixtureRule(&fixture.rules[0], "{\"destination-ip\":[\"geoip:ir\",\"!geoip:ir\"]}", fixture.rule_target);
    fixture.rules[1].target_tunnel = fixture.next;
    router_geoip_code_t *codes     = fixture.rules[0].destination_ip.geoip_codes;
    line_t              *line      = makeIpv4Line(&fixture);
    routerLinestateInitialize(lineGetState(line, fixture.router), lineGetDestinationAddressContext(line));
    router_match_t match = classify(&fixture, line);
    twfRequire(match.result == kRouterClassifyTarget && match.target == fixture.rule_target,
               "positive/negative OR did not select the first rule");
    twfRequireEqualU32(g_lookup_calls, 1, "country list performed multiple lookups");
    codes[0].negated = true;
    codes[1]         = (router_geoip_code_t) {.code = "DE", .negated = true};
    match            = classify(&fixture, line);
    twfRequire(match.target == fixture.rule_target, "negative countries were not OR-combined for an IR address");
    twfRequireEqualU32(g_lookup_calls, 2, "negative country list performed multiple lookups");

    fixture.rules[0].destination_ip.geoip_codes_count = 1;
    match                                             = classify(&fixture, line);
    twfRequire(match.result == kRouterClassifyTarget && match.target == fixture.next,
               "!geoip:ir matched Iran instead of selecting the later rule");
    router_tstate_t *ts = tunnelGetState(fixture.router);
    ts->rules_count     = 1;
    match               = classify(&fixture, line);
    twfRequire(match.result == kRouterClassifyDefault && match.target == NULL,
               "!geoip:ir did not fall through to default for Iran");
    codes[0]        = (router_geoip_code_t) {.code = "US", .negated = true};
    ts->rules_count = 2;
    match           = classify(&fixture, line);
    twfRequire(match.target == fixture.rule_target, "negative country match did not win over a later rule");

    routerRuleDestroyConditions(&fixture.rules[0]);
    parseFixtureRule(
        &fixture.rules[0], "{\"destination-ip\":\"!geoip:us\",\"destination-port\":443}", fixture.rule_target);
    match = classify(&fixture, line);
    twfRequire(match.target == fixture.next, "negative GeoIP match bypassed another field's constraint");
    line->routing_context.dest_ctx.port = 443;
    match                               = classify(&fixture, line);
    twfRequire(match.target == fixture.rule_target, "matching GeoIP and port fields failed conjunction");
    routerLinestateDestroy(line, lineGetState(line, fixture.router));
    releaseTestLine(&fixture, line);
    fixtureTeardown(&fixture);
}

static void caseGeoipRecordStructure(void)
{
    // MMDB map headers e0/e1/e2 encode 0/1/2 entries; 00 04 is an empty array.
    // G, H, R and B are UTF-8 control bytes for 7, 8, 18 and 2-byte strings.
    static const struct
    {
        const char *name;
        const char *record;
        uint32_t    size;
        bool        has_country;
        bool        failed;
    } cases[] = {
#define RECORD_CASE(name, record, has_country, failed) {name, record, sizeof(record) - 1, has_country, failed}
        RECORD_CASE("string record", "BIR", false, true),
        RECORD_CASE("array record", "\x00\x04", false, true),
        RECORD_CASE("string country", "\xe1GcountryBIR", false, true),
        RECORD_CASE("array country", "\xe1Gcountry\x00\x04", false, true),
        RECORD_CASE("string registered country", "\xe1Rregistered_countryBIR", false, true),
        RECORD_CASE("array registered country", "\xe1Rregistered_country\x00\x04", false, true),
        RECORD_CASE(
            "bad country before healthy fallback", "\xe2GcountryBIRRregistered_country\xe1Hiso_codeBIR", false, true),
        RECORD_CASE("absent countries", "\xe0", false, false),
        RECORD_CASE("country maps without ISO codes", "\xe2Gcountry\xe0Rregistered_country\xe0", false, false),
        RECORD_CASE("registered fallback with absent country", "\xe1Rregistered_country\xe1Hiso_codeBIR", true, false),
        RECORD_CASE("registered fallback with absent primary ISO",
                    "\xe2Gcountry\xe0Rregistered_country\xe1Hiso_codeBIR",
                    true,
                    false),
        RECORD_CASE("healthy primary skips malformed fallback",
                    "\xe2Gcountry\xe1Hiso_codeBIRRregistered_country\x00\x04",
                    true,
                    false),
#undef RECORD_CASE
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        for (unsigned source = 0; source < 2; ++source)
        {
            for (unsigned negated = 0; negated < 2; ++negated)
            {
                twfSetCase(cases[i].name);
                router_fixture_t fixture;
                fixtureSetup(&fixture);
                useGeoipRule(&fixture, source, negated != 0);
                fixture.rules[1].target_tunnel = fixture.next;
                router_tstate_t *ts            = tunnelGetState(fixture.router);
                line_t          *line          = makeIpv4Line(&fixture);
                routerLinestateInitialize(lineGetState(line, fixture.router), lineGetDestinationAddressContext(line));
                g_record      = cases[i].record;
                g_record_size = cases[i].size;

                // Cover both Init/deferred classification and refusal to select
                // either a later catch-all rule or the default on malformed data.
                for (unsigned later_rule = 0; later_rule < 2; ++later_rule)
                {
                    ts->rules_count = 1 + later_rule;
                    for (unsigned during_init = 0; during_init < 2; ++during_init)
                    {
                        router_match_ctx_t mctx = {
                            .router_state = ts,
                            .line         = line,
                            .line_state   = lineGetState(line, fixture.router),
                            .payload      = (const uint8_t *) "hi",
                            .payload_len  = 2,
                        };
                        router_match_t match =
                            during_init ? routerClassifyDuringInit(ts, &mctx) : routerClassify(ts, &mctx);
                        twfRequire(mctx.evaluation_failed == cases[i].failed,
                                   "GeoIP record structure produced the wrong evaluation status");
                        if (cases[i].failed)
                        {
                            twfRequire(match.result == kRouterClassifyError && match.target == NULL,
                                       "malformed GeoIP container selected a target or default");
                        }
                        else
                        {
                            const bool expected = cases[i].has_country != (negated != 0);
                            twfRequire(match.result ==
                                           (expected || later_rule ? kRouterClassifyTarget : kRouterClassifyDefault),
                                       "valid GeoIP record changed country matching");
                            twfRequire(match.target == (expected     ? fixture.rule_target
                                                        : later_rule ? fixture.next
                                                                     : NULL),
                                       "valid GeoIP record selected the wrong route");
                        }
                    }
                }
                g_record      = NULL;
                g_record_size = 0;
                routerLinestateDestroy(line, lineGetState(line, fixture.router));
                releaseTestLine(&fixture, line);
                fixtureTeardown(&fixture);
            }
        }
    }
}

int main(void)
{
    caseGeoipRecordStructure();
    for (unsigned source = 0; source < 2; ++source)
    {
        for (unsigned negated = 0; negated < 2; ++negated)
        {
            caseClassificationStopsAtEvaluationError(kInjectLookupError, false, negated, source, "MMDB lookup error");
            caseClassificationStopsAtEvaluationError(kInjectGetValueError, false, negated, source, "MMDB value error");
            caseClassificationStopsAtEvaluationError(kInjectBadIsoCode, false, negated, source, "ISO wrong type");
            caseClassificationStopsAtEvaluationError(kInjectBadIsoSize, false, negated, source, "ISO wrong size");
            caseClassificationStopsAtEvaluationError(kInjectBadIsoLetters, false, negated, source, "ISO nonletters");
            caseClassificationStopsAtEvaluationError(
                kInjectBadRegisteredCountry, false, negated, source, "registered country read error");
            caseGeoipLookupOutcome(kInjectNoEntry, negated, source, 0, "no country record");
            caseGeoipLookupOutcome(kInjectNoCountry, negated, source, 2, "record without country codes");
            caseGeoipLookupOutcome(kInjectNoCountryPath, negated, source, 6, "country maps absent");
            caseGeoipLookupOutcome(kInjectRegisteredCountry, negated, source, 4, "registered country fallback");
            caseGeoipLookupOutcome(kInjectIpv6InIpv4Database, negated, source, 0, "IPv6 in IPv4 database");
        }
    }
    caseClassificationStopsAtEvaluationError(kInjectRegexError, true, false, false, "cregex reports CREG_MATCHERROR");
    caseUndecidedLineIsClosedSafely(false);
    caseUndecidedLineIsClosedSafely(true);
    caseHealthyGeoipStillRoutes();
    caseInitMetadataErrorBeforeProtocol(false);
    caseInitMetadataErrorBeforeProtocol(true);
    caseNoEligibleAddress();
    caseGeoipLookupCache();
    caseNumericShortCircuit();
    caseTokenOrAndRuleOrdering();

    printf("router_evaluation_failure_test: all cases passed\n");
    return 0;
}
