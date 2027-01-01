#pragma once

/* Included by http_proxy_server_lifecycle_test.c after its line and branch fixtures. */

static tunnel_t *localConfig(const char *json, bool valid)
{
    node_t node = {.type               = (char *) "HttpProxyServer",
                   .next               = (char *) "out",
                   .hash_next          = 1,
                   .node_settings_json = cJSON_Parse(json)};
    require(node.node_settings_json != NULL, "test JSON");
    tunnel_t *t = httpproxyserverTunnelCreate(&node);
    require((t != NULL) == valid, "unexpected local configuration acceptance");
    cJSON_Delete(node.node_settings_json);
    if (t)
    {
        t->node          = NULL; /* No runtime callback below needs the temporary configuration node. */
        hps_tstate_t *ts = tunnelGetState(t);
        require(ts->auth_mode == kHpsAuthLocal && ! ts->user_controller.instance && ! ts->auth_node && ! ts->auth,
                "local configuration created tracked topology");
        httpproxyserverTunnelOnPrepare(t);
    }
    return t;
}

static void localConfiguration(void)
{
    const char *bad[] = {
        "{}",
        "{\"users\":null}",
        "{\"users\":[]}",
        "{\"users\":{}}",
        "{\"users\":true}",
        "{\"no-auth\":true,\"users\":null}",
        "{\"users\":[],\"auth-client-node-name\":null}",
        "{\"users\":[null]}",
        "{\"users\":[\"u:p\"]}",
        "{\"users\":[{}]}",
        "{\"users\":[{\"username\":\"u\"}]}",
        "{\"users\":[{\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":1,\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":null}]}",
        "{\"users\":[{\"username\":\"\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"\"}]}",
        "{\"users\":[{\"username\":\"u:p\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\\n\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\\u007f\"}]}",
        "{\"users\":[{\"username\":\"u\",\"username\":\"v\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"password\":\"q\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"limit\":0}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"enabled\":true}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\",\"expire-at-ms\":0}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\"},{\"username\":\"u\",\"password\":\"p\"}]}",
        "{\"users\":[{\"username\":\"u\",\"password\":\"p\"},{}]}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
        localConfig(bad[i], false);
    tunnel_t     *t  = localConfig("{\"no-auth\":false,\"users\":[{\"username\":\"u\",\"password\":\"p:q\"},"
                                   "{\"username\":\"u\",\"password\":\"p\"},{\"username\":\"v\",\"password\":\"p\"}]}",
                              true);
    hps_tstate_t *ts = tunnelGetState(t);
    require(ts->user_count == 3 && ! stringCompare(ts->users[0].password, "p:q"),
            "local settings did not own their credential copies");
    httpproxyserverTunnelDestroy(t, wwLifecycleStartupRollback());
    char component[257], json[1024];
    memorySet(component, 'x', 255);
    component[255] = 0;
    stringNPrintf(json, sizeof(json), "{\"users\":[{\"username\":\"%s\",\"password\":\"%s\"}]}", component, component);
    t = localConfig(json, true);
    httpproxyserverTunnelDestroy(t, wwLifecycleStartupRollback());
    component[255] = 'x';
    component[256] = 0;
    stringNPrintf(json, sizeof(json), "{\"users\":[{\"username\":\"%s\",\"password\":\"p\"}]}", component);
    localConfig(json, false);
    stringNPrintf(json, sizeof(json), "{\"users\":[{\"username\":\"u\",\"password\":\"%s\"}]}", component);
    localConfig(json, false);
}

static const char kAliceRequest[]   = "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: a\r\n"
                                      "Proxy-Authorization: Basic YWxpY2U6b25l\r\nAuthorization: Bearer origin\r\n\r\n";
static const char kBobRequest[]     = "GET http://127.0.0.1:80/b HTTP/1.1\r\nHost: a\r\n"
                                      "Proxy-Authorization: Basic Ym9iOnR3bw==\r\n\r\n";
static const char kTrackedRequest[] = "GET http://127.0.0.1:80/a HTTP/1.1\r\nHost: a\r\n"
                                      "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n";
static const char kMissingAuth[]    = "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n";
static const char kAliceConnect[] =
    "CONNECT a:443 HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n";
static const char kFallbackRequest[] = "POST http://untrusted.invalid:19/a HTTP/1.1\r\nhoST: unchanged\r\n"
                                       "pRoXy-Authorization: Basic !!!\r\nConnection: X-Hop\r\nX-Hop:  value \t\r\n"
                                       "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n"
                                       "3;x=y\r\nabc\r\n0\r\n\r\npipeline";

static void finishAuthenticatedExchange(void)
{
    sendBytes(true, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\nx");
    require(! lineIsAlive(client) && ! client->aborting && client_finishes == 1 && closes == 1 &&
                strstr(received, "200 OK") && strstr(received, "Connection: close\r\n") &&
                strstr(received, "\r\n\r\nx"),
            "an admitted request did not complete its one exchange");
    finishCase();
}

static void expectLocalRejection(tunnel_chain_t *chain, const char *request, const char *status)
{
    resetClient(chain);
    sendBytes(false, request);
    require(! lineIsAlive(client) && ! opens && ! fallback_opens && client_finishes == 1 && strstr(received, status),
            "authentication error selected a branch or sent the wrong response");
    finishCase();
}

static void fullIdentityList(tunnel_chain_t *chain, const char *request)
{
    resetClient(chain);
    for (unsigned i = 0; i < kLineMaxUsers; ++i)
        lineAddAuthenticatedCredentials(client, "inherited", "value");
    sendBytes(false, request);
    require(! lineIsAlive(client) && ! opens && ! fallback_opens && strstr(received, "503"),
            "a full identity list did not reject the otherwise valid request locally");
    finishCase();
}

static void localAuthentication(tunnel_chain_t *chain)
{
    const user_handle_t inherited = {.generation = 1, .user_id = 42};
    resetClient(chain);
    lineAddUser(client, &inherited, "inherited", "value");
    sendBytes(false, kAliceRequest);
    require(backend == next && opens == 1 && lineGetUserAuthCount(client) == 2 &&
                lineGetUserAuthAt(client, 0)->has_handle && ! lineGetUserAuthAt(client, 1)->has_handle &&
                lineHasAuthenticatedCredentials(client, "alice", "one") &&
                lineHasAuthenticatedCredentials(client, "inherited", "value"),
            "local auth lost the inherited identity or installed a tracked marker");
    require(strstr(sent, "GET /a HTTP/1.1") && strstr(sent, "Connection: close\r\n") &&
                ! strstr(sent, "Proxy-Authorization") && strstr(sent, "Authorization: Bearer origin"),
            "the proxy did not strip only its own authorization header");
    const size_t first = sent_len;
    sendBytes(false, kBobRequest);
    sendBytes(true, "HTTP/1.1 100 Continue\r\n\r\n");
    sendBytes(false, kMissingAuth);
    require(lineIsAlive(client) && opens == 1 && sent_len == first && lineGetUserAuthCount(client) == 2 &&
                ! lineHasAuthenticatedCredentials(client, "bob", "two") && strstr(received, "100 Continue") &&
                ! strstr(received, "407"),
            "a pipelined header changed the admitted exchange or its identity");
    finishAuthenticatedExchange();

    resetClient(chain);
    sendBytes(false, kBobRequest);
    require(backend == next && lineGetUserAuthCount(client) == 1 &&
                lineHasAuthenticatedCredentials(client, "bob", "two"),
            "a fresh line did not publish its own local identity");
    finishAuthenticatedExchange();
    expectLocalRejection(chain, kMissingAuth, "407");
    expectLocalRejection(chain, kTrackedRequest, "407");
}

static void expectFallback(tunnel_chain_t *chain, const char *wire)
{
    resetClient(chain);
    sendBytes(false, wire);
    require(backend == fallback && opens == 1 && fallback_opens == 1 && lineIsFallback(client) &&
                ! lineGetUserAuthCount(client) && ! received_len && ! stringCompare(sent, wire),
            "authentication denial did not replay the exact input on the fallback path");
    finishCase();
}

static void trackedAuthentication(tunnel_chain_t *chain)
{
    /* Exercise the real cached lookup API using a local account table. */
    tunnel_t *auth = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), 0);
    require(auth != NULL, "account fixture allocation");
    authenticationclient_tstate_t *ats = tunnelGetState(auth);
    require(mutexTryInit(&ats->control_mutex) && rwlockTryInit(&ats->users_lock), "auth locks");
    users_t users;
    require(usersCreate(&users), "users table");
    cJSON *user_json = cJSON_Parse("{\"id\":1001,\"password\":\"user:pass\",\"enabled\":true}");
    require(user_json && usersAddUserFromJson(&users, user_json), "test account");
    cJSON_Delete(user_json);
    user_t *account = usersLookupByIdentifier(&users, 1001);
    require(account != NULL, "test account lookup");
    ats->started = ats->clock_loaded = ats->users_loaded = true;
    ats->users                                           = &users;
    atomic_init(&ats->users_generation, 7);
    hps_tstate_t *ts = tunnelGetState(proxy);
    ts->auth_mode    = kHpsAuthTracked;
    ts->auth         = auth;

    /* An installed table remains usable offline. Rejection affects only
     * the next line, even when it arrives before the current response. */
    resetClient(chain);
    const user_handle_t inherited = {.generation = 1, .user_id = 42};
    lineAddUser(client, &inherited, "inherited", "value");
    sendBytes(false, kTrackedRequest);
    require(backend == next && opens == 1 && lineGetUserAuthCount(client) == 2 &&
                lineHasAuthenticatedCredentials(client, "inherited", "value") &&
                lineHasAuthenticatedCredentials(client, "user", "pass"),
            "cached admission lost a tracked or inherited identity");
    const line_user_auth_t *marker = lineGetUserAuthAt(client, 1);
    require(marker->has_handle && marker->handle.generation == 7 && marker->handle.user_id == 1001,
            "the proxy published the wrong account handle");
    ats->auth_rejected = true;
    finishAuthenticatedExchange();
    expectLocalRejection(chain, kTrackedRequest, "503");
    ats->auth_rejected = false;
    ats->authenticated = true;
    atomicIncU64(&ats->users_generation);
    resetClient(chain);
    sendBytes(false, kTrackedRequest);
    require(backend == next && lineGetUserAuthCount(client) == 1 &&
                lineGetUserAuthAt(client, 0)->handle.generation == 8,
            "a new line used an old account generation");
    finishAuthenticatedExchange();
    userSetEnabled(account, false);
    expectLocalRejection(chain, kTrackedRequest, "407");
    userSetEnabled(account, true);

    ts->fallback = fallback;
    fullIdentityList(chain, kTrackedRequest);
    ats->auth_rejected = true;
    expectFallback(chain, kTrackedRequest);
    ats->auth_rejected = false;
    ats->users         = NULL;
    expectFallback(chain, kTrackedRequest);
    ats->users = &users;
    userSetEnabled(account, false);
    expectFallback(chain, kTrackedRequest);
    userSetEnabled(account, true);
    userSetClientViewExpiry(account, 1, true);
    expectFallback(chain, kTrackedRequest);
    userSetClientViewExpiry(account, 0, false);
    account->limit.traffic.total = 1;
    userAddTraffic(account, 2, 0);
    expectFallback(chain, kTrackedRequest);
    account->limit.traffic.total = 0;
    userSetId(account, 0);
    expectFallback(chain, kTrackedRequest);
    userSetId(account, 1001);
    expectFallback(chain, kBobRequest);
    ts->fallback  = NULL;
    ts->auth_mode = kHpsAuthNone;
    ts->auth      = NULL;
    usersDestroy(&users);
    rwlockDestroy(&ats->users_lock);
    mutexDestroy(&ats->control_mutex);
    tunnelDestroy(auth);
}

static void fallbackSelection(tunnel_chain_t *chain)
{
    /* Parsing normalizes the header. Each split must still replay the
     * original spelling, framing, body and trailing bytes exactly once. */
    const size_t length = sizeof(kFallbackRequest) - 1;
    for (size_t split = 0; split <= length; ++split)
    {
        resetClient(chain);
        delay_establishment = true;
        lineAddAuthenticatedCredentials(client, "inherited", "value");
        char prefix[sizeof(kFallbackRequest)];
        memoryCopy(prefix, kFallbackRequest, split);
        prefix[split] = 0;
        if (split)
            sendBytes(false, prefix);
        if (split < length)
            sendBytes(false, kFallbackRequest + split);
        require(backend == fallback && opens == 1 && fallback_opens == 1 && session()->phase == kHpsFallback &&
                    ! received_len && sent_len == length && ! memoryCompare(sent, kFallbackRequest, length),
                "split fallback input was lost, repeated or rewritten");
        require(lineIsFallback(client) && ! linePrefersOrdinaryReadUpstream(client) &&
                    ! linePrefersOrdinaryReadDownstream(client) &&
                    ! addresscontextHasPort(lineGetDestinationAddressContext(client)) &&
                    lineGetUserAuthCount(client) == 1 && lineHasAuthenticatedCredentials(client, "inherited", "value"),
                "fallback retained HTTP state or changed the ingress identity");
        sendBytes(false, kAliceRequest);
        require(opens == 1 && ! stringCompare(sent + length, kAliceRequest) && lineGetUserAuthCount(client) == 1,
                "a later request changed the selected fallback");
        sendBytes(true, "arbitrary non-HTTP response");
        require(! stringCompare(received, "arbitrary non-HTTP response") && ! establishments, "early fallback reply");
        submitClientPressure(true);
        tunnelPrevDownstreamEst(fallback, client);
        tunnelPrevDownstreamEst(fallback, client);
        settleServer();
        require(establishments == 2, "paused fallback suppressed a transport Est");
        clientClose();
        require(! lineIsAlive(client) && closes == 1 && ! client_finishes, "fallback Finish reached the wrong branch");
        finishCase();
    }

    const char *denials[] = {kMissingAuth,
                             "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Digest a\r\n\r\n",
                             kTrackedRequest,
                             "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\ncoalesced",
                             "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
                             "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcTAIL"};
    for (size_t i = 0; i < ARRAY_SIZE(denials); ++i)
        expectFallback(chain, denials[i]);

    resetClient(chain);
    delay_establishment = true;
    sendBytes(false, kMissingAuth);
    require(backend == fallback && ! tunnelTryRejectOpen(backend, client, kLineFailureConnect, 0),
            "authentication fallback opted in to ordinary HTTP opening errors");
    tunnelFailLine(backend, client);
    require(! lineIsAlive(client) && client->aborting && ! client_writes && ! client_finishes,
            "a failed fallback dial injected an HTTP reply");
    finishCase();

    const char *malformed[] = {
        "GET http://a/ HTTP/1.1\r\nHost: a\r\nProxy-Authorization: x\r\nProxy-Authorization: y\r\n\r\n",
        "GET http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "TRACE http://a/ HTTP/1.1\r\nHost: a\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(malformed); ++i)
    {
        resetClient(chain);
        sendBytes(false, malformed[i]);
        require(! lineIsAlive(client) && ! opens && ! fallback_opens && received_len,
                "a parser error selected fallback");
        finishCase();
    }
    fullIdentityList(chain, kAliceRequest);

    resetClient(chain);
    submitClientPressure(true);
    sendBytes(false, "OPTIONS * HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6b25l\r\n\r\n");
    require(! opens && ! received_len && lineIsAlive(client), "OPTIONS ignored client pressure or opened a branch");
    submitClientPressure(false);
    require(! lineIsAlive(client) && ! opens && strstr(received, "200 OK"), "authenticated OPTIONS was not local");
    finishCase();

    resetClient(chain);
    sendBytes(false, kAliceConnect);
    require(backend == next && session()->phase == kHpsRelay &&
                lineHasAuthenticatedCredentials(client, "alice", "one") &&
                strstr(received, "200 Connection Established"),
            "authenticated CONNECT did not open the protected path");
    sendBytes(false, kMissingAuth);
    require(opens == 1 && ! fallback_opens && ! stringCompare(sent, kMissingAuth),
            "CONNECT parsed a second proxy request");
    finishCase();

    resetClient(chain);
    sendBytes(false, kAliceRequest);
    const size_t first = sent_len;
    sendBytes(false, kMissingAuth);
    require(opens == 1 && backend == next && ! fallback_opens && sent_len == first,
            "a pipelined denial selected fallback after authentication");
    finishAuthenticatedExchange();
}

static void fallbackReplyDuringInit(tunnel_t *t, line_t *l)
{
    backendInit(t, l);
    tunnelPrevDownstreamPayload(t, l, makeInput(l, "raw local reply\r\n", representation));
    lineMarkPeerWriteShutdown(l);
    tunnelCloseFrom(t, l);
}

static void closeDuringBranchCallback(tunnel_chain_t *chain)
{
    /* Close from the source callback after selection. Both protected and
     * fallback traffic must retire only the selected branch. */
    for (unsigned raw = 0; raw < 2; ++raw)
        for (unsigned event = 2; event <= 5; ++event)
        {
            resetClient(chain);
            close_on            = event;
            const char *request = event < 4 ? kAliceRequest : kAliceConnect;
            sendBytes(false, raw ? kFallbackRequest : request);
            if (event == 3)
                sendBytes(true, raw ? "reply" : "HTTP/1.1 100 Continue\r\n\r\n");
            else if (event >= 4)
            {
                submitBackendPressure(true);
                if (event == 5)
                    submitBackendPressure(false);
            }
            require(! lineIsAlive(client) && opens == 1 && fallback_opens == raw && closes == 1 && ! client_finishes,
                    "a close during a branch callback was reflected or missed the selected branch");
            finishCase();
        }
}

static void fallbackPressure(tunnel_chain_t *chain)
{
    for (unsigned before = 0; before < 3; ++before)
    {
        resetClient(chain);
        delay_establishment = true;
        if (before)
            submitClientPressure(true);
        if (before == 2)
            submitClientPressure(false);
        sendBytes(false, kFallbackRequest);
        require(producerPaused(1) == (before == 1), "fallback Init lost the latest reader pressure");
        sendBytes(true, "reply");
        require(received_len == (before == 1 ? 0U : 5U), "fallback ignored reader permission");
        if (before == 1)
            submitClientPressure(false);
        require(! producerPaused(1) && ! stringCompare(received, "reply"), "fallback Resume did not release its reply");
        backendEof();
        require(! lineIsAlive(client) && client_finishes == 1 && ! closes, "fallback EOF was reflected");
        finishCase();
    }

    fallback->fnInitU = fallbackReplyDuringInit;
    for (unsigned paused = 0; paused < 2; ++paused)
    {
        resetClient(chain);
        delay_establishment = true;
        if (paused)
            tunnelHoldDownstreamInput(prev, client);
        sendBytes(false, kFallbackRequest);
        require(! sent_len && ! closes && ! establishments,
                "fallback Init EOF emitted replay, Est or reflected Finish");
        if (paused)
        {
            require(lineIsAlive(client) && ! received_len && lineHasPeerWriteShutdown(client),
                    "a held fallback reply lost the backend write shutdown");
            tunnelReleaseDownstreamInput(prev, client);
        }
        require(! lineIsAlive(client) && client_finishes == 1 && ! stringCompare(received, "raw local reply\r\n"),
                "a fallback reply from Init did not precede Finish");
        finishCase();
    }
    fallback->fnInitU = backendInit;
}

static void fallbackNestedInput(tunnel_t *t, line_t *l)
{
    previousEst(t, l);
    sendBytes(false, "nested-input");
}

static void fallbackBoundaries(tunnel_chain_t *chain)
{
    hps_tstate_t  *ts       = tunnelGetState(proxy);
    const uint32_t previous = ts->max_pending;
    ts->max_pending         = 65536;
    const size_t boundary   = 2U * 1024 * 1024 + ts->max_pending;
    char        *raw        = memoryAllocate(boundary + 2);
    memoryCopy(raw, kFallbackRequest, sizeof(kFallbackRequest) - 1);
    memorySet(raw + sizeof(kFallbackRequest) - 1, 'x', boundary - (sizeof(kFallbackRequest) - 1));
    raw[boundary] = 0;

    /* A reverse Est can trigger more client input while the proxy
     * still holds the suffix of the delivery that selected fallback. */
    const size_t large = 2U * 1024 * 1024 + 32768;
    raw[large]         = 0;
    prev->fnEstD       = fallbackNestedInput;
    resetClient(chain);
    sendBytes(false, raw);
    require(establishments == 1 && sent_len == large + 12 && ! memoryCompare(sent, raw, large) &&
                ! stringCompare(sent + large, "nested-input"),
            "input submitted during Est overtook the original fallback delivery");
    finishCase();
    prev->fnEstD = previousEst;
    raw[large]   = 'x';

    resetClient(chain);
    delay_establishment = true;
    pause_on_init       = true;
    sendBytes(false, raw);
    require(backend == fallback && ! sent_len && producerPaused(0) && tunnelInputBytes(proxy, client, true) == boundary,
            "fallback did not retain the full request under Init pressure");
    sendBytes(true, "raw reply while request is paused");
    require(! stringCompare(received, "raw reply while request is paused") && ! producerPaused(1),
            "the full replay budget blocked the independent response");
    submitBackendPressure(false);
    require(sent_len == boundary && ! memoryCompare(sent, raw, boundary) && ! producerPaused(0),
            "the held replay lost its header or active suffix");
    const size_t before = received_len;
    raw[boundary]       = 'x';
    raw[boundary + 1]   = 0;
    /* The whole delivery is larger than two ordinary handoffs. The
     * relay must keep the original cursor while it is blocked. */
    sent_len = 0;
    sent[0]  = 0;
    submitBackendPressure(true);
    sendBytes(false, raw);
    require(lineIsAlive(client) && ! sent_len && tunnelInputBytes(proxy, client, true) == boundary + 1,
            "large raw input escaped or failed at a retired private storage limit");
    submitBackendPressure(false);
    require(sent_len == boundary + 1 && memoryEqual(sent, raw, sent_len),
            "split fallback handoff changed the original stream");

    require(lineTryRebindBudget(proxy, client, true, NULL, 64), "fallback budget installation");
    submitBackendPressure(true);
    sendBytes(false, "x");
    require(! lineIsAlive(client) && client->aborting && received_len == before && ! closes && ! client_finishes,
            "required raw input survived hard line-budget refusal");
    finishCase();
    memoryFree(raw);
    ts->max_pending = previous;
}

static void fallbackDeadlines(tunnel_chain_t *chain)
{
    const hps_tstate_t *ts   = tunnelGetState(proxy);
    wloop_t            *loop = getWorkerLoop(0);
    for (unsigned idle = 0; idle < 2; ++idle)
    {
        resetClient(chain);
        delay_establishment = true;
        sendBytes(false, kFallbackRequest);
        hps_session_t *s = session();
        require(s->phase == kHpsFallback && ! s->directions[kHpsUpstream].header_at &&
                    ! s->directions[kHpsDownstream].header_at && s->connect_at,
                "fallback retained an HTTP deadline or lost the connection deadline");
        if (idle)
        {
            tunnelPrevDownstreamEst(fallback, client);
            settleServer();
            require(s->established && ! s->connect_at, "fallback Est did not clear the connection deadline");
        }
        const uint64_t deadline = idle ? s->progress_at + ts->idle_timeout : s->connect_at + ts->connect_timeout;
        loop->cur_hrtime        = deadline * 1000 - 1;
        fireServerTimer();
        require(lineIsAlive(client), "fallback deadline expired early");
        loop->cur_hrtime = deadline * 1000;
        fireServerTimer();
        require(! lineIsAlive(client) && ! received_len && closes == 1 && client_finishes == 1,
                "fallback timeout failed to close both sides or invented an HTTP reply");
        finishCase();
        wloopUpdateTime(loop);
    }
}

static void testAuthAndFallback(tunnel_chain_t *chain)
{
    tunnel_t *saved = proxy;
    localConfiguration();
    useProxy(local_proxy);
    localAuthentication(chain);
    hps_tstate_t *local = tunnelGetState(proxy);
    local->fallback     = fallback;
    fallbackSelection(chain);
    closeDuringBranchCallback(chain);
    fallbackPressure(chain);
    fallbackBoundaries(chain);
    fallbackDeadlines(chain);
    local->fallback = NULL;

    useProxy(saved);
    hps_tstate_t *plain = tunnelGetState(proxy);
    plain->fallback     = fallback;
    resetClient(chain);
    sendBytes(false, kMissingAuth);
    require(backend == next && ! fallback_opens, "no-auth mode selected fallback");
    finishAuthenticatedExchange();
    plain->fallback = NULL;
    trackedAuthentication(chain);
}
