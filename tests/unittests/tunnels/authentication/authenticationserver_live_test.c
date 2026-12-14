/* CTest: waterwall.authenticationserver_live_unit
 * Exercise the real producer dispatcher and the public feed selection using
 * a frozen accounting anchor. No sockets, wall-clock waits or durable writes.
 * A multipart report must not displace a complete window before validation. */
#include "AuthenticationServer/feed.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/user_runtime.h"
#include "loggers/network_logger.h"

static tunnel_t                          *server;
static line_t                            *line;
static authenticationserver_tstate_t     *ts;
static authenticationserver_session_t    *de, *nl;
static authenticationserver_api_request_t cursor = {.limit = 10};

static authenticationserver_session_t *connectSite(const char *name, const uint8_t *resume)
{
    const char *error = NULL;
    rwlockWriteLock(&ts->state_lock);
    authenticationserver_session_t *session =
        authenticationserverSessionCreate(server, name, "fixture", resume, &error);
    twfRequire(session != NULL, "producer session refused");
    session->distributed = true;
    rwlockWriteUnlock(&ts->state_lock);
    return session;
}

static void advance(uint64_t now_ms)
{
    ts->accounting_anchor_ms = now_ms;
    authenticationserverLiveTimerCallback(ts->live_timer);
}

static void sendPart(authenticationserver_session_t *site, const char *json, const char *error)
{
    const uint8_t correlation[4] = {0, 0, 0, 7};
    rwlockWriteLock(&ts->state_lock);
    sbuf_t *frame = authenticationserverDispatchRequest(kAuthenticationRequestTypeLive,
                                                        correlation,
                                                        server,
                                                        line,
                                                        site,
                                                        (const uint8_t *) json,
                                                        (uint32_t) strlen(json));
    rwlockWriteUnlock(&ts->state_lock);
    const size_t header = kAuthenticationServerResponseHeaderSize;
    twfRequire(frame != NULL && sbufGetLength(frame) >= header && memcmp(sbufGetRawPtr(frame) + 1, correlation, 4) == 0,
               "missing or uncorrelated live response");
    if (error == NULL)
        twfRequire(sbufReadUI8(frame) == kAuthenticationServerResponseTypeOk && sbufGetLength(frame) == header,
                   "valid window refused");
    else
        twfRequire(sbufReadUI8(frame) == kAuthenticationServerResponseTypeError &&
                       sbufGetLength(frame) == header + strlen(error) &&
                       memcmp(sbufGetRawPtr(frame) + header, error, strlen(error)) == 0,
                   "wrong window refusal");
    lineReuseBuffer(line, frame);
}

static void window(authenticationserver_session_t *site, unsigned seq, unsigned end, unsigned duration,
                   const char *rows)
{
    char      json[512];
    const int size = snprintf(json,
                              sizeof(json),
                              "{\"seq\":\"%u\",\"end\":\"%u\",\"duration\":%u,\"elapsed\":%u,"
                              "\"part\":0,\"last\":true,\"rows\":[%s]}",
                              seq,
                              end,
                              duration,
                              duration,
                              rows);
    twfRequire(size > 0 && (size_t) size < sizeof(json), "fixture window too long");
    sendPart(site, json, NULL);
}

static authenticationserver_live_coverage_t coverage(const char *state, uint32_t contributing)
{
    authenticationserver_live_coverage_t sample;
    rwlockReadLock(&ts->state_lock);
    authenticationserverLiveCoverageLocked(ts, authenticationserverAccountingTimeMS(ts), &sample);
    rwlockReadUnlock(&ts->state_lock);
    twfRequire(strcmp(sample.state, state) == 0 && sample.expected == 2 && sample.contributing == contributing &&
                   sample.missing == 2 - contributing && sample.disabled == 1,
               "wrong target coverage");
    return sample;
}

static void expectFeed(size_t changes, const char *state, uint64_t upload, uint64_t download, uint64_t ips,
                       uint64_t connections, uint64_t unknown)
{
    const node_api_call_context_t    context = {.deadline_ms              = UINT64_MAX,
                                                .max_response_body_size   = kAuthenticationServerApiBodyCap,
                                                .working_memory_allowance = 1024 * 1024};
    authenticationserver_feed_page_t page;
    const char                      *error = authenticationserverFeedPage(ts, &cursor, &context, &page);
    twfRequire(error == NULL && page.final && page.count == changes && strcmp(page.sample.coverage.state, state) == 0,
               "feed omitted or repeated activity");
    if (changes != 0)
    {
        const authenticationserver_feed_metric_t *metric = &page.items[0].metric;
        twfRequire(metric->id == 7 && metric->membership == 3 && ! metric->removed &&
                       metric->activity.upload_bps == upload && metric->activity.download_bps == download &&
                       metric->activity.connected_ips == ips && metric->activity.active_connections == connections &&
                       metric->activity.unknown_source_connections == unknown && metric->usage.u == 0 &&
                       metric->usage.d == 0,
                   "measured and charged quantities confused");
    }
    cursor = (authenticationserver_api_request_t) {.limit = 10};
    twfRequire(authenticationserverApiCursorDecode(page.token, &cursor), "invalid committed feed cursor");
    memoryFree(page.items);
}

static void refusals(void)
{
    twfSetCase("live admission and lexical boundaries");
    sendPart(NULL, "{}", "authentication-required");
    de->allow_stats_push = false;
    sendPart(de, "{}", "stats-push-not-allowed");
    de->allow_stats_push = true;
    de->distributed      = false;
    sendPart(de, "{}", "live-disabled");
    de->distributed                      = true;
    de->accounting_client->live_disabled = true;
    sendPart(de, "{}", "live-disabled");
    de->accounting_client->live_disabled = false;
    const char *invalid[]                = {
        "{\"seq\":\"1\",\"\\u0073eq\":\"2\",\"end\":\"10000\",\"duration\":500,\"part\":0,\"last\":true,\"rows\":[]}",
        "{\"seq\":\"01\",\"end\":\"10000\",\"duration\":500,\"part\":0,\"last\":true,\"rows\":[]}",
        "{\"seq\":\"1\",\"end\":\"10000\",\"duration\":500.0,\"part\":0,\"last\":true,\"rows\":[]}",
        "{\"seq\":\"1\",\"end\":\"10000\",\"duration\":500,\"part\":0,\"last\":true,\"rows\":[]}[]",
        "{\"seq\":\"1\",\"end\":\"10000\",\"duration\":500,\"part\":0,\"last\":true,\"rows\":[[\"7\",\"3\",\"0\",\"1\","
                       "2,1]]}",
        "{\"seq\":\"1\",\"end\":\"10000\",\"duration\":500,\"part\":0,\"last\":true,"
                       "\"rows\":[[\"7\",\"3\",\"18446744073709551616\",\"0\",0,0]]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
        sendPart(de, invalid[i], "invalid-live-window");
    twfRequire(ts->live_bytes == 0 && ts->live_end_ms == 0, "invalid input retained sample state");
}

static void twoSites(void)
{
    twfSetCase("two-location aggregate and same-window replacement");
    expectFeed(1, "missing", 0, 0, 0, 0, 0);
    window(de, 1, 10000, 500, "[\"7\",\"3\",\"0\",\"5000000\",2,15]");
    coverage("missing", 0);
    window(nl, 1, 10000, 500, "[\"7\",\"3\",\"0\",\"2000000\",1,8]");
    expectFeed(1, "healthy", 0, 14000000, 3, 23, 0);
    window(de, 1, 10000, 500, "");
    expectFeed(0, "healthy", 0, 0, 0, 0, 0);
    window(de, 2, 10000, 500, "[\"7\",\"3\",\"324\",\"0\",1,3,1]");
    expectFeed(1, "healthy", 648, 4000000, 2, 11, 1);

    twfSetCase("first subwindow bytes and final gauges");
    advance(10250);
    window(de, 3, 10250, 250, "[\"7\",\"3\",\"200\",\"25\",1,2]");
    advance(10500);
    window(de, 4, 10500, 250, "");
    window(nl, 2, 10500, 500, "[\"7\",\"3\",\"50\",\"0\",1,2]");
    expectFeed(1, "healthy", 500, 50, 1, 2, 0);

    twfSetCase("incomplete and duplicate multipart reports preserve prior gauges");
    advance(11000);
    sendPart(nl,
             "{\"seq\":\"3\",\"end\":\"11000\",\"duration\":500,\"part\":0,\"last\":false,"
             "\"rows\":[[\"7\",\"3\",\"0\",\"40\",1,1]]}",
             NULL);
    sendPart(nl,
             "{\"seq\":\"3\",\"end\":\"11000\",\"duration\":500,\"part\":2,\"last\":true,"
             "\"rows\":[[\"8\",\"3\",\"0\",\"40\",1,1]]}",
             "invalid-live-part");
    sendPart(nl,
             "{\"seq\":\"3\",\"end\":\"11000\",\"duration\":500,\"part\":1,\"last\":true,"
             "\"rows\":[[\"7\",\"3\",\"0\",\"40\",1,1]]}",
             "invalid-live-window");
    twfRequire(coverage("healthy", 2).end_ms == 10500, "incomplete frame advanced the measurement watermark");
    window(de, 5, 11000, 500, "[\"7\",\"2\",\"700\",\"800\",1,2]");
    window(nl, 4, 11000, 500, "");
    expectFeed(1, "healthy", 0, 0, 0, 0, 0);
    advance(11500);
    window(de, 6, 11500, 500, "");
    window(nl, 5, 11500, 500, "");
    twfRequire(coverage("healthy", 2).end_ms == 11500, "empty window did not renew coverage");
    expectFeed(0, "healthy", 0, 0, 0, 0, 0);
}

static void outages(void)
{
    twfSetCase("partial coverage, late completion and session replacement");
    advance(12000);
    window(de, 7, 12000, 500, "[\"7\",\"3\",\"0\",\"0\",1,2]");
    window(nl, 6, 12000, 300, "");
    advance(12249);
    twfRequire(coverage("healthy", 2).end_ms == 11500, "premature partial publication");
    advance(12250);
    twfRequire(coverage("partial", 1).incompatible == 1, "missing incompatible contributor");
    expectFeed(1, "partial", 0, 0, 1, 2, 0);
    window(nl, 7, 12000, 500, "[\"7\",\"3\",\"0\",\"1024\",0,1,1]");
    expectFeed(1, "healthy", 0, 2048, 1, 3, 1);
    uint8_t old_token[64];
    memoryCopy(old_token, nl->token, sizeof(old_token));
    nl = connectSite("NL", nl->accounting_client->accounting_epoch);
    rwlockReadLock(&ts->state_lock);
    twfRequire(authenticationserverSessionFindByTokenLocked(server, old_token) == NULL,
               "superseded session still authorized");
    rwlockReadUnlock(&ts->state_lock);
    expectFeed(1, "partial", 0, 0, 1, 2, 0);

    twfSetCase("late and stale observations never refresh current rates");
    advance(12750);
    expectFeed(1, "missing", 0, 0, 0, 0, 0);
    window(nl, 1, 12000, 500, "[\"7\",\"3\",\"0\",\"4096\",1,1]");
    twfRequire(coverage("missing", 0).late == 1, "stale report contributed to live data");
    advance(13500);
    expectFeed(0, "stale", 0, 0, 0, 0, 0);
    window(de, 8, 13500, 500, "[\"7\",\"3\",\"0\",\"18446744073709551615\",0,0]");
    window(nl, 2, 13500, 500, "");
    expectFeed(1, "healthy", 0, UINT64_MAX, 0, 0, 0);
}

static void multipart(void)
{
    twfSetCase("4097 observations with a skewed producer");
    advance(14000);
    const size_t capacity = kAuthenticationLiveMaxPartBytes;
    char        *json     = memoryAllocate(capacity);
    size_t       written  = (size_t) snprintf(json,
                                       capacity,
                                       "{\"seq\":\"9\",\"end\":\"14000\",\"duration\":500,\"part\":0,"
                                              "\"last\":false,\"rows\":[");
    /* IDs retired since capture have no contribution, including those in
     * the first part. The final part still carries a current membership. */
    for (uint32_t i = 0; i < kAuthenticationMaxBatchEntries; ++i)
    {
        twfRequire(written < capacity, "fixture header overflow");
        written += (size_t) snprintf(
            json + written, capacity - written, "%s[\"%u\",\"3\",\"0\",\"10\",1,1]", i == 0 ? "" : ",", i + 100);
    }
    twfRequire(written <= capacity - 3, "fixture exceeded live part bound");
    memoryCopy(json + written, "]}", 3);
    sendPart(de, json, NULL);
    memoryFree(json);
    window(nl, 3, 14000, 500, "");
    twfRequire(coverage("healthy", 2).end_ms == 13500, "staging escaped before completion");
    sendPart(de,
             "{\"seq\":\"9\",\"end\":\"14000\",\"duration\":500,\"part\":1,\"last\":true,"
             "\"rows\":[[\"7\",\"3\",\"475\",\"250\",0,0]]}",
             NULL);
    expectFeed(1, "healthy", 950, 500, 0, 0, 0);
}

static void delayedSweep(void)
{
    twfSetCase("restore a public baseline taken during a delayed expiry sweep");
    ts->accounting_anchor_ms = 15000;
    cursor                   = (authenticationserver_api_request_t) {.limit = 10};
    expectFeed(1, "missing", 0, 0, 0, 0, 0);
    window(de, 10, 15000, 500, "[\"7\",\"3\",\"475\",\"250\",0,0]");
    window(nl, 4, 15000, 500, "");
    expectFeed(1, "healthy", 950, 500, 0, 0, 0);
}

static void fractionalRates(void)
{
    twfSetCase("combine unrounded bytes from subwindows and sites");
    advance(17000);
    /* Start a new group of samples after all old arrays have expired. */
    ts->live_interval_ms = 1500;
    advance(18750);
    window(de, 11, 18750, 750, "[\"7\",\"3\",\"1\",\"1\",1,2]");
    advance(19500);
    window(de, 12, 19500, 750, "[\"7\",\"3\",\"1\",\"0\",1,1]");
    window(nl, 5, 19500, 1500, "[\"7\",\"3\",\"1\",\"1\",1,1]");
    expectFeed(1, "healthy", 2, 1, 2, 2, 0);
}

static void exhaustedBudget(void)
{
    twfSetCase("a capacity refusal preserves the last completed window");
    const size_t retained = ts->live_bytes;
    ts->live_bytes        = kAuthenticationServerLiveMaxBytes;
    sendPart(de,
             "{\"seq\":\"13\",\"end\":\"19500\",\"duration\":1500,\"part\":0,\"last\":true,"
             "\"rows\":[[\"7\",\"3\",\"0\",\"4000\",1,1]]}",
             "live-resource-limit");
    twfRequire(ts->live_bytes == kAuthenticationServerLiveMaxBytes, "refusal leaked or freed a reservation");
    ts->live_bytes = retained;
    cursor         = (authenticationserver_api_request_t) {.limit = 10};
    expectFeed(1, "healthy", 2, 1, 2, 2, 0);
}

int main(void)
{
    twfSetCase("producer measurement fixture");
    twfRequire(createNetworkLogger(NULL, false) != NULL && userTestRuntimeInitialize(), "runtime setup failed");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 32);
    nodeApiRegistryInitialize();
    server = tunnelCreate(NULL, sizeof(authenticationserver_tstate_t), 0);
    twfRequire(server != NULL, "server allocation failed");
    line = twfLineCreate(0);
    ts   = tunnelGetState(server);
    rwlockinit(&ts->state_lock);
    twfRequire(usersCreate(&ts->store.users), "users init failed");
    user_t account;
    twfRequire(userCreate(&account, "fixture-account"), "account init failed");
    userSetId(&account, 7);
    account.membership = 3;
    twfRequire(usersAddUser(&ts->store.users, &account), "account insertion failed");
    userDestroy(&account);
    ts->database_loaded       = true;
    ts->store.config_revision = 1;
    ts->auth_clients_count    = 3;
    ts->auth_clients          = memoryAllocateZero(ts->auth_clients_count * sizeof(*ts->auth_clients));
    const char *names[]       = {"DE", "NL", "idle"};
    for (size_t i = 0; i < ARRAY_SIZE(names); ++i)
    {
        ts->auth_clients[i].name             = stringDuplicate(names[i]);
        ts->auth_clients[i].secret           = stringDuplicate("fixture");
        ts->auth_clients[i].allow_stats_push = true;
        ts->auth_clients[i].live_disabled    = i == 2;
    }
    ts->live_expected        = 2;
    ts->live_interval_ms     = 500;
    ts->file_save_rate_ms    = 60000;
    ts->accounting_anchor_ms = 10000;
    /* Freeze elapsed time. Only advance() changes the accounting clock. */
    ts->accounting_monotonic_ms = UINT64_MAX;
    authenticationserverTunnelOnStart(server);
    twfRequire(ts->live_timer != NULL, "measurement timer missing");
    de = connectSite("DE", NULL);
    nl = connectSite("NL", NULL);
    refusals();
    twoSites();
    outages();
    multipart();
    delayedSweep();
    fractionalRates();
    exhaustedBudget();
    twfRequire(! ts->database_dirty && ts->store.stats_revision == 0 && ts->store.config_revision == 1,
               "live samples mutated durable account state");
    authenticationserverTunnelOnWorkerQuiesce(server, 0, wwLifecycleStartupRollback());
    twfRequire(ts->live_timer == NULL, "measurement timer remained armed");
    authenticationserverSessionsDestroy(ts);
    twfRequire(ts->live_bytes == 0, "measurement storage leaked at shutdown");
    twfLineDestroy(line);
    authenticationserverTunnelDestroy(server, wwLifecycleStartupRollback());
    nodeApiRegistryDestroy();
    twfWorkerEnvTeardown(&env);
    userTestRuntimeCleanup();
    networkloggerDestroy();
    return 0;
}
