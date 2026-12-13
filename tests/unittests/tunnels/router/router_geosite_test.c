/*
 * Covers: router geosite.
 * Cases: testNoGeositeRuleDoesNotRequirePath, testGeositeRuleRequiresPath,
 * testMissingReferencedListFails, testCompiledGeositeMatchesSupportedRuleTypes,
 * testOrdinaryDomainPatterns, testMixedNormalAndGeositeOrSemantics, testRepeatedListCompilesOnceAndAttachesBothRules,
 * testCompiledGeositeStcReadLookupsDoNotMutateSets, testDomainlessDestinationDoesNotMatch; the driver
 * lists the remaining cases
 * CTest: waterwall.router_geosite_unit
 */
#include "Router/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "modules/destination_domain/destination_domain.h"

#include <pthread.h>
#include <unistd.h>


static line_t *testLineCreate(void)
{
    line_t *line = memoryAllocateCacheAlignedZero(sizeof(*line));
    require(line != NULL, "failed to allocate test line");
    memorySet(line->active_tunnels_mask, 0xFF, sizeof(line->active_tunnels_mask));
    line->alive = true;
    return line;
}

static void testLineDestroy(line_t *line)
{
    addresscontextReset(&line->routing_context.src_ctx);
    addresscontextReset(&line->routing_context.dest_ctx);
    memoryFreeAligned(line);
}

static cJSON *parseJsonObject(const char *text)
{
    cJSON *json = cJSON_Parse(text);
    require(json != NULL, "failed to parse test JSON");
    require(cJSON_IsObject(json), "test JSON is not an object");
    return json;
}

static cJSON *settingsWithPath(const char *path)
{
    cJSON *settings = cJSON_CreateObject();
    require(settings != NULL, "failed to allocate settings object");
    require(cJSON_AddStringToObject(settings, "geosite-db-path", path) != NULL, "failed to add geosite-db-path");
    return settings;
}

static router_rule_t parseDestinationDomainRule(const char *json_text)
{
    router_rule_t rule = {0};
    cJSON        *json = parseJsonObject(json_text);
    require(routerDestinationDomainParse(&rule, json, 0) == kRouterFieldPresent, "destination-domain parse failed");
    cJSON_Delete(json);
    return rule;
}

static router_tstate_t geositeStateWithRule(router_rule_t *rule)
{
    router_tstate_t ts = {0};
    ts.rules           = rule;
    ts.rules_count     = 1;
    return ts;
}

static void writeTestFile(const char *path, const char *text)
{
    require(writeFile(path, text, stringLength(text)), "failed to write geosite test file");
}

static void makeTestPath(char *out, size_t out_len, const char *suffix)
{
    int written = snprintf(out, out_len, "/tmp/waterwall_router_geosite_%ld_%s.json", (long) getpid(), suffix);
    require(written > 0 && (size_t) written < out_len, "failed to build test path");
}

static void setDestinationDomain(line_t *line, const char *domain)
{
    addresscontextReset(&line->routing_context.dest_ctx);
    addresscontextDomainSetByString(&line->routing_context.dest_ctx, domain);
}

static bool ruleMatchesDomain(router_tstate_t *ts, router_rule_t *rule, const char *domain)
{
    line_t *line = testLineCreate();
    setDestinationDomain(line, domain);

    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = line,
    };
    bool matched = routerDestinationDomainMatch(rule, &mctx);

    testLineDestroy(line);
    return matched;
}

typedef struct geosite_set_snapshot_s
{
    uint8_t  set_bytes[sizeof(router_geosite_domain_set_t)];
    uint8_t *meta_bytes;
    uint8_t *table_bytes;
    size_t   meta_size;
    size_t   table_size;
} geosite_set_snapshot_t;

typedef struct geosite_thread_probe_s
{
    const router_geosite_compiled_list_t *list;
    atomic_bool                          *start;
    atomic_uint                          *ready_count;
    bool                                  ok;
} geosite_thread_probe_t;

enum
{
    kGeositeThreadSafetyReaders    = 8,
    kGeositeThreadSafetyIterations = 50000
};

static void geositeSnapshotSet(const router_geosite_domain_set_t *set, geosite_set_snapshot_t *snapshot)
{
    memoryZero(snapshot, sizeof(*snapshot));
    memoryCopy(snapshot->set_bytes, set, sizeof(*set));

    require(set->bucket_count >= 0, "STC set bucket count is negative");
    if (set->bucket_count == 0)
    {
        return;
    }

    require(set->meta != NULL, "STC set has buckets without metadata");
    require(set->table != NULL, "STC set has buckets without table storage");

    snapshot->meta_size  = sizeof(*set->meta) * (size_t) set->bucket_count;
    snapshot->table_size = sizeof(*set->table) * (size_t) set->bucket_count;

    snapshot->meta_bytes = memoryAllocate(snapshot->meta_size);
    require(snapshot->meta_bytes != NULL, "failed to snapshot STC set metadata");
    memoryCopy(snapshot->meta_bytes, set->meta, snapshot->meta_size);

    snapshot->table_bytes = memoryAllocate(snapshot->table_size);
    require(snapshot->table_bytes != NULL, "failed to snapshot STC set table");
    memoryCopy(snapshot->table_bytes, set->table, snapshot->table_size);
}

static void geositeSnapshotDestroy(geosite_set_snapshot_t *snapshot)
{
    if (snapshot->meta_bytes != NULL)
    {
        memoryFree(snapshot->meta_bytes);
        snapshot->meta_bytes = NULL;
    }
    if (snapshot->table_bytes != NULL)
    {
        memoryFree(snapshot->table_bytes);
        snapshot->table_bytes = NULL;
    }
    snapshot->meta_size  = 0;
    snapshot->table_size = 0;
}

static bool geositeSnapshotStillMatches(const router_geosite_domain_set_t *set, const geosite_set_snapshot_t *snapshot)
{
    if (memoryCompare(snapshot->set_bytes, set, sizeof(*set)) != 0)
    {
        return false;
    }

    if (snapshot->meta_size > 0 && memoryCompare(snapshot->meta_bytes, set->meta, snapshot->meta_size) != 0)
    {
        return false;
    }

    if (snapshot->table_size > 0 && memoryCompare(snapshot->table_bytes, set->table, snapshot->table_size) != 0)
    {
        return false;
    }

    return true;
}

static void *geositeThreadSafetyReader(void *userdata)
{
    geosite_thread_probe_t *probe = userdata;

    atomic_fetch_add(probe->ready_count, 1U);
    while (! atomic_load(probe->start))
    {
    }

    probe->ok = true;
    for (uint32_t i = 0; i < kGeositeThreadSafetyIterations; ++i)
    {
        probe->ok =
            probe->ok && routerGeositeCompiledListMatches(probe->list, "www.azure.com", stringLength("www.azure.com"));
        probe->ok = probe->ok &&
                    routerGeositeCompiledListMatches(probe->list, "login.azure.com", stringLength("login.azure.com"));
        probe->ok = probe->ok && routerGeositeCompiledListMatches(
                                     probe->list, "asset-cdn.example", stringLength("asset-cdn.example"));
        probe->ok =
            probe->ok && ! routerGeositeCompiledListMatches(probe->list, "badazure.com", stringLength("badazure.com"));
        probe->ok = probe->ok &&
                    routerGeositeCompiledListMatches(probe->list, "ignored.example", stringLength("ignored.example"));
    }

    return NULL;
}

static const char *validGeositeJson(void)
{
    return "{\"format\":\"waterwall-router-geosite-v1\",\"lists\":["
           "{\"name\":\"azure\",\"code\":null,\"file_path\":null,\"resource_hash\":null,\"domains\":["
           "{\"type\":\"domain\",\"value\":\"azure.com.\",\"attributes\":[{\"key\":\"test\",\"type\":\"bool\","
           "\"value\":true},{\"key\":\"rank\",\"type\":\"int64\",\"value\":9223372036854775807}]},"
           "{\"type\":\"full\",\"value\":\"login.azure.com.\",\"attributes\":[]},"
           "{\"type\":\"plain\",\"value\":\"cdn\",\"attributes\":[]},"
           "{\"type\":\"regex\",\"value\":\"^ignored\\\\.example$\",\"attributes\":[]},"
           "{\"type\":\"regex\",\"value\":\"^speed\\\\.[a-z]{2,6}\\\\.example$\",\"attributes\":[]},"
           "{\"type\":\"regex\",\"value\":\"^lazy[0-9]{2}?\\\\.example$\",\"attributes\":[]}"
           "]},"
           "{\"name\":\"cn\",\"code\":null,\"file_path\":null,\"resource_hash\":null,\"domains\":["
           "{\"type\":\"domain\",\"value\":\"example.cn\",\"attributes\":[]}"
           "]}"
           "]}";
}

static void testNoGeositeRuleDoesNotRequirePath(void)
{
    router_tstate_t ts       = {0};
    cJSON          *settings = cJSON_CreateObject();
    require(settings != NULL, "failed to allocate empty settings object");

    require(routerGeositeOpenIfNeeded(&ts, settings), "geosite compiler required a path without geosite rules");
    require(ts.geosite_lists == NULL, "geosite lists were compiled without geosite rules");
    require(ts.geosite_lists_count == 0, "geosite list count changed without geosite rules");
    require(ts.geosite_db_path == NULL, "geosite DB path stored without geosite rules");

    cJSON_Delete(settings);
}

static void testGeositeRuleRequiresPath(void)
{
    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:azure\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = cJSON_CreateObject();
    require(settings != NULL, "failed to allocate empty settings object");

    require(routerRuleTableNeedsGeosite(&ts), "geosite rule was not detected");
    require(! routerGeositeOpenIfNeeded(&ts, settings), "geosite rule was accepted without geosite-db-path");
    require(ts.geosite_lists == NULL, "geosite lists leaked after missing path");
    require(ts.geosite_db_path == NULL, "geosite DB path leaked after missing path");

    routerDestinationDomainDestroy(&rule);
    cJSON_Delete(settings);
}

static void testMissingReferencedListFails(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "missing_list");
    writeTestFile(path, validGeositeJson());

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:missing\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    require(! routerGeositeOpenIfNeeded(&ts, settings), "missing referenced geosite list was accepted");
    require(ts.geosite_lists == NULL, "compiled geosite lists leaked after missing list");
    require(ts.geosite_db_path == NULL, "geosite DB path leaked after missing list");

    routerDestinationDomainDestroy(&rule);
    cJSON_Delete(settings);
    remove(path);
}

static void testCompiledGeositeMatchesSupportedRuleTypes(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "valid");
    writeTestFile(path, validGeositeJson());

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"GeoSite:AZURE\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    require(routerGeositeOpenIfNeeded(&ts, settings), "failed to compile valid geosite JSON");
    require(ts.geosite_lists != NULL, "valid geosite JSON did not produce compiled lists");
    require(ts.geosite_lists_count == 1, "duplicate or missing compiled geosite list");
    require(ts.geosite_db_path != NULL, "valid geosite JSON did not store the DB path");
    require(rule.destination_domain.geosite_lists_count == 1, "rule was not attached to compiled geosite list");

    require(ruleMatchesDomain(&ts, &rule, "login.azure.com"), "full geosite rule did not match exact host");
    require(ruleMatchesDomain(&ts, &rule, "www.azure.com"), "domain geosite rule did not match subdomain");
    require(ruleMatchesDomain(&ts, &rule, "AZURE.COM."), "geosite host normalization did not match root domain");
    require(ruleMatchesDomain(&ts, &rule, "asset-cdn.example"), "plain geosite rule did not match substring");
    require(ruleMatchesDomain(&ts, &rule, "ignored.example"), "regex geosite rule did not match exact host");
    require(ruleMatchesDomain(&ts, &rule, "IGNORED.EXAMPLE"), "regex geosite rule was not case-insensitive");
    require(ruleMatchesDomain(&ts, &rule, "speed.abcde.example"), "regex geosite bounded repetition did not match");
    require(ruleMatchesDomain(&ts, &rule, "lazy12.example"), "regex geosite lazy bounded repetition did not match");
    require(! ruleMatchesDomain(&ts, &rule, "badazure.com"), "domain geosite rule matched a partial suffix");
    require(! ruleMatchesDomain(&ts, &rule, "speed.abcdefg.example"),
            "regex geosite bounded repetition matched too many characters");
    require(! ruleMatchesDomain(&ts, &rule, "lazy1.example"),
            "regex geosite lazy bounded repetition matched too few characters");

    routerDestinationDomainDestroy(&rule);
    routerGeositeClose(&ts);
    require(ts.geosite_lists == NULL, "geosite close did not clear compiled lists");
    require(ts.geosite_lists_count == 0, "geosite close did not clear compiled list count");
    require(ts.geosite_db_path == NULL, "geosite close did not clear DB path");

    cJSON_Delete(settings);
    remove(path);
}

static void testPlainPatternsPreservePunctuation(void)
{
    const struct
    {
        const char *type;
        const char *pattern;
        const char *matching_host;
        const char *nonmatching_host;
    } cases[] = {
        {"plain", "GOOGLE.", "WWW.Google.test", "googleevil.test"},
        {"keyword", "GOOGLE.", "WWW.Google.test", "googleevil.test"},
        {"plain", ".", "www.example", "localhost"},
    };

    char path[256];
    makeTestPath(path, sizeof(path), "plain_punctuation");
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        char json[256];
        int  written =
            snprintf(json,
                     sizeof(json),
                     "{\"lists\":[{\"name\":\"punctuation\",\"domains\":[{\"type\":\"%s\",\"value\":\"%s\"}]}]}",
                     cases[i].type,
                     cases[i].pattern);
        require(written > 0 && (size_t) written < sizeof(json), "failed to build plain-pattern geosite JSON");
        writeTestFile(path, json);

        router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:punctuation\"}");
        router_tstate_t ts       = geositeStateWithRule(&rule);
        cJSON          *settings = settingsWithPath(path);

        require(routerGeositeOpenIfNeeded(&ts, settings), "failed to compile plain-pattern geosite JSON");
        require(ruleMatchesDomain(&ts, &rule, cases[i].matching_host),
                "plain geosite pattern lost literal punctuation or case-insensitive matching");
        require(! ruleMatchesDomain(&ts, &rule, cases[i].nonmatching_host),
                "plain geosite pattern matched without its literal punctuation");

        routerDestinationDomainDestroy(&rule);
        routerGeositeClose(&ts);
        cJSON_Delete(settings);
    }
    remove(path);
}

static void testOrdinaryDomainPatterns(void)
{
    // Router preserves trailing dots in ordinary settings. Sharing the matcher
    // with SniffRouter must not widen a literal "*." into a catch-all.
    router_rule_t rule =
        parseDestinationDomainRule("{\"destination-domain\":[\"EXACT.test.\",\"*.SuFfix.test.\",\"*.\",\"x*y.test\"]}");
    router_tstate_t ts = geositeStateWithRule(&rule);
    require(! routerRuleTableNeedsGeosite(&ts), "ordinary patterns requested a GeoSite database");
    require(ruleMatchesDomain(&ts, &rule, "exact.TEST."), "literal pattern lost its trailing dot");
    require(! ruleMatchesDomain(&ts, &rule, "exact.test"), "literal pattern incorrectly trimmed its trailing dot");
    require(ruleMatchesDomain(&ts, &rule, "sub.suffix.test."), "suffix pattern lost its trailing dot");
    require(! ruleMatchesDomain(&ts, &rule, "sub.suffix.test"), "suffix pattern incorrectly trimmed its trailing dot");
    require(! ruleMatchesDomain(&ts, &rule, "suffix.test."), "suffix pattern matched the root");
    require(ruleMatchesDomain(&ts, &rule, "*."), "literal star-dot pattern lost its dot");
    require(ruleMatchesDomain(&ts, &rule, "x*y.test"), "interior star was not matched literally");
    require(! ruleMatchesDomain(&ts, &rule, "xay.test"), "interior star acted as a wildcard");
    routerDestinationDomainDestroy(&rule);

    rule = parseDestinationDomainRule("{\"destination-domain\":\"*\"}");
    require(ruleMatchesDomain(&ts, &rule, "any.test"), "catch-all failed to match a domain");
    line_t            *line = testLineCreate();
    router_match_ctx_t mctx = {.router_state = &ts, .line = line};
    require(! routerDestinationDomainMatch(&rule, &mctx), "catch-all matched an absent domain");
    testLineDestroy(line);
    routerDestinationDomainDestroy(&rule);
}

static void testMixedNormalAndGeositeOrSemantics(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "mixed");
    writeTestFile(path, validGeositeJson());

    cJSON *json =
        parseJsonObject("{\"destination-domain\":[\"geosite:azure\",\"plain.example.test\",\"*.wildcard.test\"]}");
    router_rule_t rule = {0};
    uint32_t      count;
    require(routerRuleParseConditions(&rule, json, 0, &count) && count == 1, "failed to parse mixed rule");
    cJSON_Delete(json);
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    require(routerGeositeOpenIfNeeded(&ts, settings), "failed to compile mixed geosite rule");
    line_t            *line = testLineCreate();
    router_lstate_t    ls   = {.network_offer = kRouterNetworkTcp};
    router_match_ctx_t mctx = {.router_state = &ts, .line = line, .line_state = &ls};
    setDestinationDomain(line, "PLAIN.example.test");
    require(routerClassifyDuringInit(&ts, &mctx).result == kRouterClassifyTarget, "literal domain did not match");
    require(! mctx.geosite_host.ready, "literal domain match unnecessarily prepared a GeoSite lookup");

    setDestinationDomain(line, "WWW.AZURE.COM.");
    require(routerClassifyDuringInit(&ts, &mctx).result == kRouterClassifyTarget, "GeoSite domain did not match");
    require(mctx.geosite_host.ready && stringCompare(mctx.geosite_host.host, "www.azure.com") == 0,
            "normalized GeoSite host was not saved for later rules");

    setDestinationDomain(line, "other.example.test");
    require(routerClassifyDuringInit(&ts, &mctx).result == kRouterClassifyDefault,
            "new decision reused a previous GeoSite host");
    testLineDestroy(line);

    require(ruleMatchesDomain(&ts, &rule, "sub.WILDCARD.test"), "wildcard suffix did not match");
    require(! ruleMatchesDomain(&ts, &rule, "wildcard.test"), "wildcard matched the root domain");
    require(! ruleMatchesDomain(&ts, &rule, ".wildcard.test"), "wildcard accepted an empty subdomain");

    routerRuleDestroyConditions(&rule);
    routerGeositeClose(&ts);
    cJSON_Delete(settings);
    remove(path);
}

static void testRepeatedListCompilesOnceAndAttachesBothRules(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "duplicate");
    writeTestFile(path, validGeositeJson());

    router_rule_t rules[2] = {
        parseDestinationDomainRule("{\"destination-domain\":\"geosite:azure\"}"),
        parseDestinationDomainRule("{\"destination-domain\":[\"geosite:AZURE\",\"geosite:azure\"]}"),
    };
    router_tstate_t ts = {
        .rules       = rules,
        .rules_count = 2,
    };
    cJSON *settings = settingsWithPath(path);

    require(routerGeositeOpenIfNeeded(&ts, settings), "failed to compile repeated geosite rules");
    require(ts.geosite_lists_count == 1, "same geosite list was compiled more than once");
    require(rules[0].destination_domain.geosite_lists_count == 1, "first rule did not get geosite handle");
    require(rules[1].destination_domain.geosite_lists_count == 1, "second rule did not deduplicate geosite handles");
    require(rules[0].destination_domain.geosite_lists[0] == rules[1].destination_domain.geosite_lists[0],
            "rules did not share the same compiled geosite handle");

    require(ruleMatchesDomain(&ts, &rules[0], "www.azure.com"), "first repeated geosite rule did not match");
    require(ruleMatchesDomain(&ts, &rules[1], "login.azure.com"), "second repeated geosite rule did not match");

    routerDestinationDomainDestroy(&rules[0]);
    routerDestinationDomainDestroy(&rules[1]);
    routerGeositeClose(&ts);
    cJSON_Delete(settings);
    remove(path);
}

static void testCompiledGeositeStcReadLookupsDoNotMutateSets(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "thread_safety");
    writeTestFile(path, validGeositeJson());

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:azure\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    require(routerGeositeOpenIfNeeded(&ts, settings), "failed to compile geosite thread-safety rule");
    require(rule.destination_domain.geosite_lists_count == 1, "thread-safety rule did not get geosite handle");

    const router_geosite_compiled_list_t *list = rule.destination_domain.geosite_lists[0];

    geosite_set_snapshot_t full_before = {0};
    geosite_set_snapshot_t root_before = {0};
    geositeSnapshotSet(&list->full_domains, &full_before);
    geositeSnapshotSet(&list->root_domains, &root_before);

    pthread_t              threads[kGeositeThreadSafetyReaders];
    geosite_thread_probe_t probes[kGeositeThreadSafetyReaders];
    atomic_bool            start;
    atomic_uint            ready_count;
    atomic_init(&start, false);
    atomic_init(&ready_count, 0U);

    for (uint32_t i = 0; i < kGeositeThreadSafetyReaders; ++i)
    {
        probes[i] = (geosite_thread_probe_t) {
            .list        = list,
            .start       = &start,
            .ready_count = &ready_count,
            .ok          = false,
        };
        require(pthread_create(&threads[i], NULL, geositeThreadSafetyReader, &probes[i]) == 0,
                "failed to create geosite STC reader thread");
    }

    while (atomic_load(&ready_count) != kGeositeThreadSafetyReaders)
    {
    }
    atomic_store(&start, true);

    for (uint32_t i = 0; i < kGeositeThreadSafetyReaders; ++i)
    {
        require(pthread_join(threads[i], NULL) == 0, "failed to join geosite STC reader thread");
        require(probes[i].ok, "concurrent geosite STC reader returned an unexpected match result");
    }

    require(geositeSnapshotStillMatches(&list->full_domains, &full_before),
            "STC full-domain hash set mutated during read-only geosite lookups");
    require(geositeSnapshotStillMatches(&list->root_domains, &root_before),
            "STC root-domain hash set mutated during read-only geosite lookups");

    geositeSnapshotDestroy(&full_before);
    geositeSnapshotDestroy(&root_before);
    routerDestinationDomainDestroy(&rule);
    routerGeositeClose(&ts);
    cJSON_Delete(settings);
    remove(path);
}

static void testDomainlessDestinationDoesNotMatch(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "domainless");
    writeTestFile(path, validGeositeJson());

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:azure\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);
    require(routerGeositeOpenIfNeeded(&ts, settings), "failed to compile geosite rule");

    line_t            *line = testLineCreate();
    router_match_ctx_t mctx = {
        .router_state = &ts,
        .line         = line,
    };
    require(! routerDestinationDomainMatch(&rule, &mctx), "domainless destination matched geosite rule");

    testLineDestroy(line);
    routerDestinationDomainDestroy(&rule);
    routerGeositeClose(&ts);
    cJSON_Delete(settings);
    remove(path);
}

static void testInvalidJsonFailsAndCleansState(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "invalid");

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:azure\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    static const char *const invalid[] = {
        "{\"lists\":[{\"name\":\"azure\",\"domains\":[{\"type\":\"bogus\",\"value\":\"example.com\"}]}]}",
        "{\"lists\":[{\"name\":\"azure\",\"domains\":[{\"type\":\"full\",\"value\":\"example.com\","
        "\"attributes\":[{\"key\":\"rank\",\"type\":\"int64\",\"value\":1.0}]}]}]}",
        "{\"lists\":[{\"name\":\"azure\",\"domains\":[]}]}oops",
        "{\"lists\":[{\"name\":\"azure\",\"domains\":[]}]} {}",
        "{\"lists\":[{\"name\":\"azure\",\"domains\":[]}]}\v",
        "{\"lists\":[{\"name\":\"azure\",\"domains\":[]}],\"lists\":[]}",
        "{\"lists\":[{\"name\":\"azure\\u0000suffix\",\"domains\":[]}]}",
        "{\"lists\":[{\"name\":\"azure\",\"code\":\"\xff\",\"domains\":[]}]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        writeTestFile(path, invalid[i]);
        require(! routerGeositeOpenIfNeeded(&ts, settings), "invalid GeoSite document was accepted");
        require(ts.geosite_lists == NULL && ts.geosite_db_path == NULL, "invalid GeoSite document leaked state");
    }

    static const char document[] = "{\"lists\":[{\"name\":\"azure\",\"domains\":[]}]}";
    require(writeFile(path, document, sizeof(document)), "failed to append NUL to GeoSite test file");
    require(! routerGeositeOpenIfNeeded(&ts, settings), "trailing NUL after GeoSite DB was accepted");

    writeTestFile(path, "\xef\xbb\xbf{\"lists\":[{\"name\":\"azure\",\"domains\":[]}]} \r\n\t");
    require(routerGeositeOpenIfNeeded(&ts, settings), "valid GeoSite DB with BOM and JSON whitespace failed");
    routerDestinationDomainDestroy(&rule);
    routerGeositeClose(&ts);
    cJSON_Delete(settings);
    remove(path);
}

static void testNegatedGeositeTokenFails(void)
{
    static const char *const cases[] = {
        "{\"destination-domain\":\"!geosite:azure\"}",
        "{\"destination-domain\":[\"example.com\",\"!GeoSite:Azure\"]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        router_rule_t rule = {0};
        cJSON        *json = parseJsonObject(cases[i]);
        require(routerDestinationDomainParse(&rule, json, 0) == kRouterFieldError,
                "negated GeoSite token accepted as a literal domain");
        routerDestinationDomainDestroy(&rule);
        cJSON_Delete(json);
    }
}

static void testInvalidRegexFailsAndCleansState(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "invalid_regex");

    const char *json =
        "{\"format\":\"waterwall-router-geosite-v1\",\"lists\":[{\"name\":\"broken\",\"domains\":[{\"type\":"
        "\"regex\",\"value\":\"(\",\"attributes\":[]}]}]}";
    writeTestFile(path, json);

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:broken\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    require(! routerGeositeOpenIfNeeded(&ts, settings), "invalid geosite regex was accepted");
    require(ts.geosite_lists == NULL, "compiled geosite lists leaked after invalid regex");
    require(ts.geosite_db_path == NULL, "geosite DB path leaked after invalid regex");

    routerDestinationDomainDestroy(&rule);
    cJSON_Delete(settings);
    remove(path);
}

static void testEmptyGeositeTokenFails(void)
{
    char path[256];
    makeTestPath(path, sizeof(path), "empty_token");
    writeTestFile(path, validGeositeJson());

    router_rule_t   rule     = parseDestinationDomainRule("{\"destination-domain\":\"geosite:\"}");
    router_tstate_t ts       = geositeStateWithRule(&rule);
    cJSON          *settings = settingsWithPath(path);

    require(! routerGeositeOpenIfNeeded(&ts, settings), "empty geosite token was accepted");

    routerDestinationDomainDestroy(&rule);
    cJSON_Delete(settings);
    remove(path);
}

int main(void)
{
    testCaseSet("router_geosite_test");
    testNoGeositeRuleDoesNotRequirePath();
    testGeositeRuleRequiresPath();
    testMissingReferencedListFails();
    testCompiledGeositeMatchesSupportedRuleTypes();
    testPlainPatternsPreservePunctuation();
    testOrdinaryDomainPatterns();
    testMixedNormalAndGeositeOrSemantics();
    testRepeatedListCompilesOnceAndAttachesBothRules();
    testCompiledGeositeStcReadLookupsDoNotMutateSets();
    testDomainlessDestinationDoesNotMatch();
    testInvalidJsonFailsAndCleansState();
    testNegatedGeositeTokenFails();
    testInvalidRegexFailsAndCleansState();
    testEmptyGeositeTokenFails();

    return 0;
}
