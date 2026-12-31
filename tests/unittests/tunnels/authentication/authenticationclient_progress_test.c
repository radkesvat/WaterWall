/* CTest: waterwall.authenticationclient_progress_unit
 * Real worker queue, control lines, timers and parsing with a controlled clock. */
#include "AuthenticationClient/structure.h"
#include "application_shutdown.h"
#include "control_turn.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#define TWF_CUSTOM_PROCESS_API_WRAPS
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#undef TWF_CUSTOM_PROCESS_API_WRAPS
#include "fixtures/protocols/adapter_feedback.h"
#include "fixtures/user_runtime.h"
#include "loggers/network_logger.h"
#include "wloop_internal.h"
#include <pthread.h>

static bool    allow_controller_shutdown;
_Noreturn void __wrap_abortProgramNow(int exit_code);
bool           __real_requestProgramShutdown(int exit_code);
bool           __wrap_requestProgramShutdown(int exit_code);

_Noreturn void __wrap_abortProgramNow(int exit_code)
{
    fprintf(stderr, "FAIL [%s]: a line-local failure called abortProgramNow(%d)\n", testCaseName(), exit_code);
    fflush(stderr);
    _Exit(1);
}

bool __wrap_requestProgramShutdown(int exit_code)
{
    if (allow_controller_shutdown)
        return __real_requestProgramShutdown(exit_code);
    fprintf(stderr, "FAIL [%s]: a line-local failure called requestProgramShutdown(%d)\n", testCaseName(), exit_code);
    fflush(stderr);
    _Exit(1);
}

static bool refuse_message_wakeup;
bool        __real_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool        __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool        __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event)
{
    return ! refuse_message_wakeup && __real_wloopPostEvent(loop, event);
}

static uint32_t retry_random;
uint32_t        __wrap_fastRand32(void);
uint32_t        __wrap_fastRand32(void)
{
    return retry_random;
}

static atomic_ullong clock_us;
unsigned long long   __wrap_getHRTimeUs(void);
unsigned long long   __wrap_getHRTimeUs(void)
{
    return atomicLoadU64(&clock_us);
}
static twf_worker_env_t env;
static master_pool_t   *messages;
static tunnel_t        *client, *transport;
static tunnel_chain_t  *chain;
static unsigned         inits, finishes, depth, maximum_depth, other_work;
static unsigned         sends, capacity_warnings;
static bool             fail_init, establish, pause_init, finish_payload;
static uint32_t         last_id;
static uint8_t          last_type, reply_type;
static cJSON           *last_live;
static bool             inspect_authentication, refuse_serialization;
static const cJSON     *authentication_json;
static const char      *authentication_secret;
static char            *authentication_text;
static size_t           authentication_secret_length, authentication_text_length;
static unsigned         wiped_json_secrets, wiped_texts, forwarded_authentication;

char *__real_cJSON_PrintUnformatted(const cJSON *json);
char *__wrap_cJSON_PrintUnformatted(const cJSON *json);
char *__wrap_cJSON_PrintUnformatted(const cJSON *json)
{
    if (! inspect_authentication)
        return __real_cJSON_PrintUnformatted(json);
    const cJSON *secret = cJSON_GetObjectItemCaseSensitive(json, "secret");
    twfRequire(cJSON_IsString(secret) && secret->valuestring != NULL, "Authenticate JSON secret missing");
    authentication_json          = json;
    authentication_secret        = secret->valuestring;
    authentication_secret_length = strlen(secret->valuestring) + 1;
    authentication_text          = refuse_serialization ? NULL : __real_cJSON_PrintUnformatted(json);
    authentication_text_length   = authentication_text ? strlen(authentication_text) + 1 : 0;
    return authentication_text;
}

void __real_cJSON_Delete(cJSON *json);
void __wrap_cJSON_Delete(cJSON *json);
void __wrap_cJSON_Delete(cJSON *json)
{
    if (json != NULL && json == authentication_json)
    {
        for (size_t i = 0; i < authentication_secret_length; ++i)
            twfRequire(authentication_secret[i] == 0, "decoded Authenticate secret was destroyed without wiping");
        authentication_json   = NULL;
        authentication_secret = NULL;
        ++wiped_json_secrets;
    }
    __real_cJSON_Delete(json);
}

void __real_cJSON_free(void *ptr);
void __wrap_cJSON_free(void *ptr);
void __wrap_cJSON_free(void *ptr)
{
    if (ptr != NULL && ptr == authentication_text)
    {
        for (size_t i = 0; i < authentication_text_length; ++i)
            twfRequire(((const char *) ptr)[i] == 0, "serialized Authenticate was freed without wiping");
        authentication_text = NULL;
        ++wiped_texts;
    }
    __real_cJSON_free(ptr);
}

static void init(tunnel_t *t, line_t *l)
{
    ++inits;
    ++depth;
    maximum_depth = max(maximum_depth, depth);
    if (fail_init)
        tunnelCloseFrom(t, l);
    else if (establish)
        tunnelPrevDownstreamEst(t, l);
    else if (pause_init)
        tunnelHoldPressure(t, l, true);
    --depth;
}
static void finish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++finishes;
}
static input_result_t payload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    ++sends;
    last_type = ((const uint8_t *) sbufGetRawPtr(b))[68];
    memoryCopy(&last_id, (const uint8_t *) sbufGetRawPtr(b) + 69, 4);
    last_id = ntohl(last_id);
    if (last_type == kAuthenticationRequestTypeLive)
    {
        cJSON_Delete(last_live);
        last_live = cJSON_ParseWithLength((const char *) sbufGetRawPtr(b) + 77, sbufGetLength(b) - 77);
        twfRequire(cJSON_IsObject(last_live), "invalid live JSON");
    }
    if (inspect_authentication)
    {
        const size_t length = sbufGetLength(b);
        twfRequire(length > 77 &&
                       ((const uint8_t *) sbufGetRawPtr(b))[68] == kAuthenticationClientRequestTypeAuthenticate,
                   "expected forwarded Authenticate frame");
        cJSON       *json   = cJSON_ParseWithLength((const char *) sbufGetRawPtr(b) + 77, length - 77);
        const cJSON *secret = cJSON_GetObjectItemCaseSensitive(json, "secret");
        twfRequire(cJSON_IsString(secret) && strcmp(secret->valuestring, "secret") == 0,
                   "local wiping changed the already-transferred Authenticate request");
        cJSON_Delete(json);
        ++forwarded_authentication;
    }
    lineReuseBuffer(l, b);
    if (finish_payload)
        tunnelCloseFrom(t, l);
    return kInputReady;
}
static void other(void *worker, void *a, void *b, void *c)
{
    discard worker;
    discard a;
    discard b;
    discard c;
    ++other_work;
}
static void pump(uint32_t advance_ms)
{
    atomicAddU64(&clock_us, (uint64_t) advance_ms * 1000);
    for (unsigned i = 0; i < 4; ++i)
        discard wloopProcessEvents(env.loop, 0);
}
static authenticationclient_tstate_t *setup(void)
{
    atomicStoreU64(&clock_us, 100000000);
    inits = finishes = depth = maximum_depth = other_work = 0;
    sends = capacity_warnings = 0;
    fail_init = establish = pause_init = finish_payload = false;
    reply_type                             = kAuthenticationClientResponseTypePong;
    retry_random                           = 0;
    twfWorkerEnvSetup(&env, 8192, 0);
    messages = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(messages);
    GSTATE.masterpool_messages = messages;
    mutexInit(&env.worker.control_mutex);
    workerMessagesInit(&env.worker);
    twfRequire(workerMessagesOpenAdmission(&env.worker), "message admission failed");
    env.loop->status = WLOOP_STATUS_RUNNING;
    client           = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), sizeof(authenticationclient_lstate_t));
    transport        = tunnelCreate(NULL, 0, 0);
    twfRequire(client != NULL && transport != NULL, "tunnel creation failed");
    client->onLineCleanup = authenticationclientReleaseControlLine;
    client->onRetryUpstream = authenticationclientRetryControl;
    client->onProtocolProgress = authenticationclientControlReady;
    client->fnFinishD     = authenticationclientTunnelDownstreamFinish;
    client->fnEstD          = authenticationclientTunnelDownstreamEst;
    client->fnPayloadD    = authenticationclientTunnelDownstreamPayload;
    transport->fnInitU    = init;
    transport->fnFinishU  = finish;
    transport->fnPayloadU = payload;
    tunnelBind(client, transport);
    chain                             = twfChainCreate((tunnel_t *[]) {client, transport}, 2, false);
    authenticationclient_tstate_t *ts = tunnelGetState(client);
    mutexInit(&ts->control_mutex);
    rwlockinit(&ts->users_lock);
    ts->started               = true;
    ts->name                  = stringDuplicate("edge");
    ts->secret                = stringDuplicate("secret");
    ts->next_correlation_id   = 1;
    ts->max_pending_requests  = 64;
    ts->sync_max_users        = kAuthenticationDefaultSyncMaxUsers;
    ts->sync_max_bytes        = kAuthenticationDefaultSyncMaxBytes;
    ts->reconnect_interval_ms = 5000;
    ts->request_timeout_ms    = 100;
    return ts;
}

static void openAuthenticated(authenticationclient_tstate_t *ts)
{
    pause_init = true;
    authenticationclientOpenControlLine(client);
    pause_init = false;
    twfRequire(ts->control_line != NULL && ts->write_paused && ts->pending_count == 0,
               "fixture did not open a paused control line");
    /* Model a validated session before exposing request-specific test state. */
    ts->authenticated = true;
    ts->pull_requested = ts->pull_required = false;
    tunnelReleaseInput(transport, ts->control_line, true);
    twfRequire(! ts->write_paused && ! sends, "unexpected production from fixture startup");
    ts->pull_requested = ts->pull_required = true;
}

static void teardown(void)
{
    authenticationclient_tstate_t *ts = tunnelGetState(client);
    authenticationclientTunnelOnQuiesceRequest(client, wwLifecycleProcessShutdown());
    workerMessagesCloseAdmission(&env.worker);
    workerMessagesCleanupPending(&env.worker);
    twfRequire(! ts->reconnect_work_pending, "cancellation retained retry latch");
    authenticationclientTunnelOnWorkerQuiesce(client, 0, wwLifecycleProcessShutdown());
    authenticationclientTunnelOnWorkerStop(client, 0, wwLifecycleProcessShutdown());
    twfRequire(ts->control_line == NULL && ! tunnelWakePending(&ts->request_timer) && ts->reconnect_timer == NULL &&
                   ! tunnelWakePending(&ts->progress_timer) && ! tunnelWakePending(&ts->live.timer) &&
                   ts->live.rows == NULL && ! tunnelWakePending(&ts->live.continuation),
               "stop left control resources alive");
    memoryFree(ts->pending_requests);
    cJSON_free(ts->pending_batch);
    memoryFree(ts->pending_entries);
    if (ts->users != NULL)
    {
        usersDestroy(ts->users);
        memoryFreeAligned(ts->users);
    }
    if (ts->sync_baseline_users != NULL)
    {
        usersDestroy(ts->sync_baseline_users);
        memoryFreeAligned(ts->sync_baseline_users);
    }
    userActivityTrackerDestroy(ts->activity);
    cJSON_Delete(last_live);
    last_live = NULL;
    memoryFree(ts->name);
    memoryFree(ts->secret);
    mutexDestroy(&ts->control_mutex);
    rwlockDestroy(&ts->users_lock);
    twfChainDestroy(chain);
    tunnelDestroy(transport);
    tunnelDestroy(client);
    workerMessagesDestroy(&env.worker);
    mutexDestroy(&env.worker.control_mutex);
    GSTATE.masterpool_messages = NULL;
    masterpoolDestroy(messages);
    twfWorkerEnvTeardown(&env);
}
static void reply(uint32_t body, uint32_t id, bool valid)
{
    authenticationclient_tstate_t *ts     = tunnelGetState(client);
    const uint32_t                 length = valid ? 29 : (body == 17 ? 21 : 4);
    sbuf_t                        *b      = bufferpoolGetBestFit(env.pool, length, 0);
    sbufSetLength(b, length);
    memoryZero(sbufGetMutablePtr(b), length);
    uint32_t network = htonl(body);
    memoryCopy(sbufGetMutablePtr(b), &network, 4);
    if (valid)
    {
        sbufGetMutablePtr(b)[20] = reply_type;
        network                  = htonl(id);
        memoryCopy(sbufGetMutablePtr(b) + 21, &network, 4);
    }
    tunnelDownstreamPayload(client, ts->control_line, b);
}
static void *foreignRetry(void *unused)
{
    discard unused;
    for (unsigned i = 0; i < 100; ++i)
        authenticationclientScheduleReconnect(client);
    return NULL;
}
static void *foreignRetryOnce(void *unused)
{
    discard unused;
    authenticationclientScheduleReconnect(client);
    return NULL;
}

static void testForeignReconnectRefusal(void)
{
    for (unsigned enqueue_failure = 0; enqueue_failure < 2; ++enqueue_failure)
    {
        authenticationclient_tstate_t *ts = setup();
        condmutexInit(&env.worker.control_condition_mutex);
        condvarInit(&env.worker.control_condition);
        GSTATE.application_shutdown = applicationShutdownCreate();
        allow_controller_shutdown   = true;
        twfRequire(GSTATE.application_shutdown != NULL && requestProgramShutdown(0),
                   "clean shutdown controller setup failed");
        if (! enqueue_failure)
        {
            /* Pause the ordered checkpoint transition after message admission
             * closes, before the owner publishes its effective loop phase. */
            workerMessagesCloseAdmission(&env.worker);
        }
        twfRequire(! wloopIsQuiescing(env.loop) && ! ts->stopping,
                   "refusal fixture must precede the loop phase and node hook");
        refuse_message_wakeup = enqueue_failure != 0;
        pthread_t thread;
        twfRequire(pthread_create(&thread, NULL, foreignRetryOnce, NULL) == 0, "foreign retry thread failed");
        twfRequire(pthread_join(thread, NULL) == 0, "foreign retry join failed");
        refuse_message_wakeup = false;
        twfRequire(applicationShutdownGetExitCode() == (enqueue_failure ? 1 : 0),
                   "foreign retry confused admission closure with an enqueue failure");
        twfRequire(! ts->reconnect_work_pending && ts->reconnect_timer == NULL && ts->control_line == NULL,
                   "refused foreign retry retained work or touched owner resources");
        allow_controller_shutdown = false;
        applicationShutdownDestroy();
        GSTATE.application_shutdown = NULL;
        contvarDestroy(&env.worker.control_condition);
        condmutexDestroy(&env.worker.control_condition_mutex);
        teardown();
    }
}

static void openFromWake(wevent_t *event)
{
    discard event;
    authenticationclientOpenControlLine(client);
    authenticationclient_tstate_t *ts = tunnelGetState(client);
    twfRequire(inits == 1 && ts->control_line && ! ts->write_admitted && ! ts->pending_count &&
                   ! tunnelWakePending(&ts->request_timer) && ! sends,
               "Authenticate or its deadline overtook queued control-line startup");
}

static void testControlLineWake(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        authenticationclient_tstate_t *ts = setup();
        twf_adapter_yield_t            pending;
        twfAdapterYieldStart(&pending, kTunnelDispatchQuantum);
        fail_init   = mode == 0;
        pause_init  = mode == 1;
        establish   = mode == 2;
        wevent_t ev = {.cb = openFromWake};
        twfRequire(wloopPostEvent(env.loop, &ev) && wloopProcessEvents(env.loop, 0) >= 0,
                   "control-line wake did not run");
        twfAdapterYieldFinish(&pending);
        if (establish)
            twfRequire(! ts->connected && ! sends && tunnelWakePending(&ts->request_timer) && ts->pending_count == 1 &&
                           tunnelPayloadPending(ts->control_line, true),
                       "pending Est delayed Authenticate submission or its request deadline");
        else
            twfRequire(! sends && ! tunnelWakePending(&ts->request_timer) && ! ts->pending_count,
                       "refusal or active pressure admitted a control request");
        pump(0);
        if (fail_init)
            twfRequire(! ts->control_line && ts->reconnect_timer && ! sends && ! tunnelWakePending(&ts->request_timer),
                       "a rejected control line published a request or lost its retry");
        else
        {
            if (pause_init)
            {
                twfRequire(ts->write_paused && ! sends && ! tunnelWakePending(&ts->request_timer),
                           "a paused control line started Authenticate");
                tunnelReleaseInput(transport, ts->control_line, true);
            }
            twfRequire(sends == 1 && ts->pending_count == 1 && tunnelWakePending(&ts->request_timer) &&
                           last_type == kAuthenticationClientRequestTypeAuthenticate,
                       "control line missed or duplicated its first request");
        }
        teardown();
    }
}

static void testControlGenerationReplacement(void)
{
    authenticationclient_tstate_t *ts = setup();
    twf_adapter_yield_t            pending;
    twfAdapterYieldStart(&pending, 1);
    ts->reconnect_interval_ms = 0;
    pause_init                = true;
    authenticationclientOpenControlLine(client);
    line_t *old = ts->control_line;
    twfRequire(old && ! lineRunnableEventCount(old) && tunnelRetryPending(client, old, true) && ts->write_admitted &&
                   ts->write_paused && ! sends,
               "missing parked writer on the old control generation");
    lineRef(old);
    tunnelFailLine(transport, old);
    twfRequire(! lineIsAlive(old) && ! ts->control_line && ! tunnelNotifyPending(client, old, true, kNotifyInit) &&
                   ts->reconnect_work_pending,
               "Abort retained control generation or its wake");
    pump(0);
    twfAdapterYieldFinish(&pending);
    twfRequire(ts->control_line && ts->control_line != old && ts->write_paused && ! sends &&
                   ! tunnelWakePending(&ts->request_timer) && ! ts->pending_count,
               "stale control decision authorized a replacement");
    tunnelReleaseInput(transport, ts->control_line, true);
    twfRequire(sends == 1 && ts->pending_count == 1 && tunnelWakePending(&ts->request_timer) &&
                   last_type == kAuthenticationClientRequestTypeAuthenticate,
               "new control generation did not authenticate exactly once");
    twfReleaseObservedLine(old);
    teardown();
}

static void testRetryProgress(void)
{
    authenticationclient_tstate_t *ts = setup();
    ts->reconnect_interval_ms         = 0;
    fail_init                         = true;
    authenticationclientOpenControlLine(client);
    twfRequire(inits == 1 && sends == 0 && ts->control_line == NULL && ts->reconnect_work_pending,
               "Init refusal sent Authenticate or ran a synchronous retry");
    twfRequire(sendWorkerMessageForceQueueWithCleanup(0, other, NULL, NULL, NULL, NULL) == kWorkerMessageSubmitAccepted,
               "unrelated work was refused");
    pump(0);
    twfRequire(inits > 1 && maximum_depth == 1 && other_work == 1, "zero retry starved work or recursed");
    teardown();

    ts = setup();
    pthread_t threads[4];
    for (unsigned i = 0; i < 4; ++i)
        twfRequire(pthread_create(&threads[i], NULL, foreignRetry, NULL) == 0, "thread creation failed");
    for (unsigned i = 0; i < 4; ++i)
        pthread_join(threads[i], NULL);
    twfRequire(ts->reconnect_work_pending && ts->reconnect_timer == NULL, "foreign retry touched timer state");
    pump(0);
    const uint64_t due = ts->reconnect_due_ms;
    for (unsigned i = 0; i < 4; ++i)
    {
        pump(1000);
        authenticationclientScheduleReconnect(client);
        twfRequire(ts->reconnect_due_ms == due && inits == 0, "repeated request moved retry deadline");
    }
    pump(1000);
    twfRequire(inits == 1, "original retry deadline did not make progress");
    teardown();

    ts = setup();
    twfRequire(pthread_create(&threads[0], NULL, foreignRetry, NULL) == 0, "cancellation thread creation failed");
    authenticationclientTunnelOnQuiesceRequest(client, wwLifecycleProcessShutdown());
    workerMessagesCloseAdmission(&env.worker);
    pthread_join(threads[0], NULL);
    teardown();
}
static void testDeadlinesAndMalformed(void)
{
    authenticationclient_tstate_t *ts = setup();
    authenticationclientOpenControlLine(client);
    twfRequire(! ts->connected && sends == 1 && last_type == kAuthenticationClientRequestTypeAuthenticate &&
                   tunnelWakePending(&ts->request_timer) && ts->pending_count == 1,
               "Authenticate did not start its independent deadline before Est");
    pump(99);
    twfRequire(finishes == 0, "request expired early");
    pump(1);
    twfRequire(finishes == 1 && ts->control_line == NULL && ts->reconnect_timer != NULL,
               "Authenticate timeout needed optional jobs");
    teardown();

    ts = setup();
    openAuthenticated(ts);
    /* Model an authenticated session whose required initial pull completed. */
    ts->pull_requested = ts->pull_required = false;
    twfRequire(authTestSendPing(client), "first manual request failed");
    uint32_t first = last_id;
    pump(50);
    twfRequire(authTestSendPing(client), "second manual request failed");
    reply(25, first, true);
    twfRequire(ts->pending_count == 1, "reply settled another request");
    pump(50);
    twfRequire(finishes == 0, "settled request retained its deadline");
    pump(50);
    twfRequire(finishes == 1, "manual request did not expire independently");
    teardown();

    ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = false;
    twfRequire(authTestSendPing(client), "early request failed");
    pump(50);
    twfRequire(authTestSendPing(client), "later request failed");
    pump(50);
    twfRequire(finishes == 1, "later request postponed an earlier deadline");
    teardown();

    ts                     = setup();
    ts->request_timeout_ms = 0;
    establish              = true;
    authenticationclientOpenControlLine(client);
    pump(200000);
    twfRequire(! tunnelWakePending(&ts->request_timer) && finishes == 0, "zero timeout did not disable watchdog");
    teardown();
    const uint32_t malformed[] = {3, kAuthenticationClientMaxResponsePayload + 17, 17};
    for (unsigned i = 0; i < 3; ++i)
    {
        ts = setup();
        authenticationclientOpenControlLine(client);
        reply(malformed[i], 0, false);
        twfRequire(finishes == 1 && ts->reconnect_timer != NULL, "malformed response closed without retry");
        pump(5000);
        twfRequire(inits == 2, "malformed response retry needed ping");
        teardown();
    }
}

static void requestPull(void *context)
{
    authenticationclientRequestPull(context);
}

static void testPullFromTransport(void)
{
    authenticationclient_tstate_t *ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = false;
    // A public request on worker 0 can originate inside another slot's callback.
    twfRequire(tunnelRunRoot(transport, ts->control_line, requestPull, client) && ts->pull_requested && ! sends &&
                   tunnelWakePending(&ts->progress_timer),
               "nested pull ran on the transport stack or lost its continuation");
    pump(1);
    twfRequire(sends == 1 && ts->pull_in_flight && ! tunnelWakePending(&ts->progress_timer),
               "nested pull failed to run exactly once on its control line");
    teardown();
}

static void testExpiredControlLine(void)
{
    authenticationclient_tstate_t *ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = false;
    ts->request_timeout_ms                 = 0;
    twfRequire(authTestSendPing(client), "could not start a control request");
    line_t *line = ts->control_line;
    tunnelHoldDownstreamInput(client, line);
    reply(25, last_id, true);
    tunnelCloseFrom(transport, line);
    twfRequire(ts->control_line == line && lineHasCloseDeadline(line) && lineCanStartWork(line, client) &&
                   ts->pending_count == 1,
               "expected control Finish behind a blocked reply");

    /* Worker 0 receives independent pull demand before the idle sweep.
     * No request may reserve a correlation on the expired generation. */
    const uint32_t next = ts->next_correlation_id;
    atomicStoreU64(&clock_us, twfCloseDeadlineMS(line) * 1000U);
    wloopInvokeNormalCallback(env.loop, requestPull, client);
    twfRequire(ts->next_correlation_id == next && sends == 1 && ts->control_line == NULL && ! ts->pending_count &&
                   ts->reconnect_timer,
               "late pull consumed a correlation or skipped transport-loss cleanup");
    teardown();
}

static void testPausedProgress(void)
{
    authenticationclient_tstate_t *ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = true;
    authenticationclientScheduleSyncProgress(client);
    twfRequire(tunnelWakePending(&ts->progress_timer), "eligible synchronization did not schedule progress");
    tunnelHoldPressure(transport, ts->control_line, true);
    authenticationclientResumeSync(client);
    for (unsigned i = 0; i < 20; ++i)
    {
        pump(1);
        twfRequire(! tunnelWakePending(&ts->progress_timer) && ts->pending_count == 0,
                   "paused synchronization armed repeated progress work");
    }
    tunnelReleaseInput(transport, ts->control_line, true);
    twfRequire(ts->pull_in_flight && ts->pending_count == 1, "retry did not continue remembered synchronization");
    teardown();
}

static void captureCapacityWarning(int level, const char *data, int length)
{
    discard level;
    discard length;
    if (strstr(data, "AuthenticationClient: pending request") != NULL)
        ++capacity_warnings;
}

static void testPendingCapacityProgress(void)
{
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        authenticationclient_tstate_t *ts = setup();
        ts->max_pending_requests          = 1;
        ts->request_timeout_ms            = mode == 0 ? 0 : 100;
        openAuthenticated(ts);
        ts->pull_requested = ts->pull_required = false;
        twfRequire(authTestSendPing(client), "capacity Ping failed");
        const uint32_t ping     = last_id;
        logger_handler original = getNetworkLoggerHandle();
        loggerSetHandler(getNetworkLogger(), captureCapacityWarning);
        authenticationclientRequestPull(client);
        authenticationclientRequestPush(client);
        for (unsigned i = 0; i < 20; ++i)
        {
            authenticationclientResumeSync(client);
            authenticationclientScheduleSyncProgress(client);
            pump(1);
            twfRequire(sends == 1 && ts->pending_count == 1 && ! tunnelWakePending(&ts->progress_timer) &&
                           ts->pending_batch == NULL && ts->pull_requested && ts->push_requested,
                       "full pending table sent, rebuilt a batch, lost demand or spun its progress timer");
        }
        loggerSetHandler(getNetworkLogger(), original);
        twfRequire(capacity_warnings == 0, "ordinary pending capacity pressure emitted a warning");
        wtimer_t *deadline = ts->request_timer.timer;
        reply(25, ping + 1, true);
        twfRequire(sends == 1 && ts->pending_count == 1 && ! tunnelWakePending(&ts->progress_timer) &&
                       ts->request_timer.timer == deadline,
                   "stale Pong freed capacity or invented a wakeup");
        if (mode == 2)
        {
            reply_type = kAuthenticationClientResponseTypeSession;
            reply(25, ping, true);
            twfRequire(sends == 1 && ts->control_line == NULL &&
                           ts->last_failure == kAuthenticationClientFailureInvalidResponse,
                       "invalid matching response resumed queued work before semantic validation");
        }
        else if (mode == 3)
        {
            pump(80);
            twfRequire(sends == 1 && ts->control_line == NULL &&
                           ts->last_failure == kAuthenticationClientFailureTimeout,
                       "full pending table prevented the absolute request timeout");
        }
        else
        {
            finish_payload = mode == 1;
            reply(25, ping, true);
            twfRequire(sends == 2 && last_type == kAuthenticationClientRequestTypeGetUsersPage &&
                           (finish_payload ? ts->control_line == NULL : ts->pull_in_flight),
                       "matching Pong did not autonomously resume queued work or handle synchronous Finish");
        }
        teardown();
    }

    authenticationclient_tstate_t *ts = setup();
    ts->max_pending_requests          = 1;
    openAuthenticated(ts);
    ts->pull_required                 = false;
    ts->pull_requested                = true;
    twfRequire(! authTestSendPingData(client, NULL, kAuthenticationClientMaxRequestData + 1U) &&
                   ts->pending_count == 0 && tunnelWakePending(&ts->progress_timer) && sends == 0,
               "local send rollback did not defer a capacity continuation");
    pump(1);
    twfRequire(sends == 1 && ts->pull_in_flight, "rollback continuation lost an explicit ordinary pull");
    teardown();

    ts = setup();
    openAuthenticated(ts);
    ts->pull_required                 = false;
    ts->pull_requested                = true;
    authenticationclientRemovePendingById(client, 999);
    twfRequire(! tunnelWakePending(&ts->progress_timer), "stale rollback correlation invented a continuation");
    authenticationclientScheduleSyncProgress(client);
    twfRequire(tunnelWakePending(&ts->progress_timer), "ordinary explicit pull was missing from runnable work");
    authenticationclientTunnelOnQuiesceRequest(client, wwLifecycleProcessShutdown());
    pump(1);
    twfRequire(sends == 0 && ! tunnelWakePending(&ts->progress_timer), "quiescence rearmed capacity continuation");
    teardown();
}

static char     diagnostic[1024];
static unsigned diagnostic_count;
static void     captureDiagnostic(int level, const char *data, int length)
{
    discard level;
    if (strstr(data, "AuthenticationClient: request ") == NULL)
        return;
    twfRequire(length >= 0 && (size_t) length < sizeof(diagnostic), "unbounded refusal diagnostic");
    memoryCopy(diagnostic, data, (size_t) length);
    diagnostic[length] = 0;
    ++diagnostic_count;
}

static void errorReply(const uint8_t *data, uint32_t length)
{
    authenticationclient_tstate_t *ts = tunnelGetState(client);
    sbuf_t                        *b  = bufferpoolGetBestFit(env.pool, 29 + length, 0);
    sbufSetLength(b, 29 + length);
    memoryZero(sbufGetMutablePtr(b), 29);
    uint32_t number = htonl(25 + length);
    memoryCopy(sbufGetMutablePtr(b), &number, 4);
    sbufGetMutablePtr(b)[20] = kAuthenticationClientResponseTypeError;
    number                   = htonl(last_id);
    memoryCopy(sbufGetMutablePtr(b) + 21, &number, 4);
    number = htonl(length);
    memoryCopy(sbufGetMutablePtr(b) + 25, &number, 4);
    memoryCopy(sbufGetMutablePtr(b) + 29, data, length);
    tunnelDownstreamPayload(client, ts->control_line, b);
}

static void testRefusalClassificationAndDiagnostics(void)
{
    static const char *errors[] = {"stats-push-not-allowed",
                                   "invalid-usage-batch",
                                   "usage-digest-failed",
                                   "unknown-error",
                                   "usage-replay-conflict",
                                   "usage-sequence-invalid",
                                   "accounting-continuity-lost",
                                   "authentication-required"};
    for (unsigned i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i)
    {
        authenticationclient_tstate_t *ts = setup();
        openAuthenticated(ts);
        ts->pending_batch                 = stringDuplicate("retained-batch");
        ts->pending_batch_length          = (uint32_t) stringLength(ts->pending_batch);
        ts->accounting_epoch[0]           = 'a';
        ts->next_batch_sequence           = 7;
        twfRequire(authenticationclientSendPushUserStats(client), "classification push not sent");
        errorReply((const uint8_t *) errors[i], (uint32_t) stringLength(errors[i]));
        const bool terminal = i >= 4 && i <= 6;
        twfRequire(ts->continuity_error == terminal && ts->stats_push_refused == (i < 4) &&
                       ts->next_batch_sequence == 7 && strcmp(ts->pending_batch, "retained-batch") == 0 &&
                       (terminal ? ts->reconnect_timer == NULL : ts->reconnect_timer != NULL),
                   "error classification changed retained accounting or terminal behavior");
        if (i < 4)
            twfRequire(ts->last_failure == (i == 0 ? kAuthenticationClientFailureStatsPushDenied
                                                   : kAuthenticationClientFailureStatsPushRejected),
                       "nonterminal refusal has the wrong bounded status classification");
        teardown();
    }

    authenticationclient_tstate_t *ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = false;
    twfRequire(authTestSendPing(client), "diagnostic request failed");
    uint8_t bytes[160];
    memorySet(bytes, 1, sizeof(bytes));
    const uint8_t special[] = {'\r', '\n', 0x1B, '\t', 0, '\\', 0xC0, 0xFF, 0x7F, 'A'};
    memoryCopy(bytes, special, sizeof(special));
    logger_handler original = getNetworkLoggerHandle();
    loggerSetHandler(getNetworkLogger(), captureDiagnostic);
    diagnostic_count = 0;
    errorReply(bytes, sizeof(bytes));
    loggerSetHandler(getNetworkLogger(), original);
    twfRequire(diagnostic_count == 1 && strlen(diagnostic) < 650 &&
                   strstr(diagnostic, "\\x0D\\x0A\\x1B\\x09\\x00\\\\\\xC0\\xFF\\x7FA") != NULL &&
                   strstr(diagnostic, "...[truncated]") != NULL,
               "remote diagnostic did not escape every byte or mark truncation");
    for (size_t i = 0; diagnostic[i] != '\0'; ++i)
        twfRequire((diagnostic[i] >= 0x20 && diagnostic[i] <= 0x7E) ||
                       (diagnostic[i] == '\n' && diagnostic[i + 1] == '\0'),
                   "remote error injected a physical line or terminal control");
    twfRequire(! ts->continuity_error && ts->last_failure == kAuthenticationClientFailureRemoteError,
               "diagnostic escaping changed protocol classification");
    teardown();
}
static void testOwnedAuthenticateCleanup(void)
{
    for (unsigned path = 0; path < 3; ++path)
    {
        authenticationclient_tstate_t *ts = setup();
        wiped_json_secrets = wiped_texts = forwarded_authentication = 0;
        inspect_authentication                                      = true;
        refuse_serialization                                        = path == 2;
        if (path == 0)
        {
            establish = true;
            authenticationclientOpenControlLine(client);
            twfRequire(ts->control_line != NULL, "Authenticate transport open");
        }
        else
            twfRequire(! authenticationclientSendAuthenticate(client), "refused Authenticate unexpectedly sent");
        twfRequire(wiped_json_secrets == 1 && wiped_texts == (path == 2 ? 0U : 1U) &&
                       forwarded_authentication == (path == 0 ? 1U : 0U) && authentication_json == NULL &&
                       authentication_text == NULL,
                   "Authenticate success/refusal/serialization failure did not settle owned sensitive copies");
        inspect_authentication = refuse_serialization = false;
        teardown();
    }
}

static void testRepeatedSyncBackoff(void)
{
    authenticationclient_tstate_t *ts = setup();
    ts->reconnect_interval_ms         = 0;
    const uint64_t now                = getHRTimeUs() / 1000;
    authenticationclientRecordFailure(client, kAuthenticationClientFailureTransportClosed, 0);
    twfRequire(ts->sync_retry_streak == 1 && ts->sync_retry_not_before_ms == now,
               "first zero retry lost its queue semantics");
    uint64_t delay = 1000;
    for (unsigned n = 2; n <= 12; ++n)
    {
        retry_random = (uint32_t) (delay / 4);
        authenticationclientRecordFailure(
            client, kAuthenticationClientFailureInvalidResponse, kAuthenticationClientRequestTypeGetUsersPage);
        twfRequire(ts->sync_retry_streak == n && ts->sync_retry_not_before_ms == now + delay + delay / 4,
                   "retry exponential delay/cap/jitter bound changed");
        const uint64_t due = ts->sync_retry_not_before_ms;
        authenticationclientOpenControlLine(client);
        authenticationclientResumeSync(client);
        authenticationclientScheduleReconnect(client);
        twfRequire(inits == 0 && ts->pending_count == 0 && ts->sync_retry_not_before_ms == due &&
                       ! tunnelWakePending(&ts->progress_timer) && ts->reconnect_timer != NULL,
                   "direct work bypassed or extended failed-sync backoff");
        delay = min(delay * 2, UINT64_C(60000));
    }
    authenticationclient_status_t snapshot;
    authenticationclientStatusSnapshot(client, false, 0, 0, &snapshot);
    twfRequire(snapshot.sync_retry_streak == 12 && snapshot.sync_retry_remaining_ms == 75000 &&
                   snapshot.sync_retry_failure == kAuthenticationClientFailureInvalidResponse,
               "status lost fixed retry facts");
    /* A published earlier timer cannot open the line ahead of the effective
     * deadline; it reschedules rather than spinning a short progress timer. */
    pump(1000);
    twfRequire(inits == 0 && ts->reconnect_timer != NULL, "obsolete retry bypassed later failure deadline");
    pump(74000);
    twfRequire(inits == 1, "backoff did not provide its own wakeup with optional jobs disabled");
    teardown();
}

static void testCredentialRejectionBackoff(void)
{
    authenticationclient_tstate_t *ts = setup();
    ts->reconnect_interval_ms         = 0;
    const uint64_t now                = getHRTimeUs() / 1000;
    for (uint32_t attempt = 1; attempt <= 5; ++attempt)
    {
        authenticationclientRecordFailure(
            client, kAuthenticationClientFailureCredentialRejected, kAuthenticationClientRequestTypeAuthenticate);
        const uint64_t delay = attempt <= 2 ? 1000 : UINT64_C(1000) << (attempt - 2);
        twfRequire(ts->sync_retry_streak == attempt && ts->sync_retry_not_before_ms == now + delay,
                   "credential rejection bypassed bounded retry backoff");
        authenticationclientScheduleReconnect(client);
        twfRequire(inits == 0 && ! ts->reconnect_work_pending && ts->reconnect_timer != NULL,
                   "credential rejection queued an immediate retry");
    }
    teardown();
}

static void testFirstUseWaitsForPendingCapacity(void)
{
    authenticationclient_tstate_t *ts = setup();
    ts->max_pending_requests          = 1;
    ts->request_timeout_ms            = 0;
    ts->traffic_multiplier            = kUserTrafficMultiplierScale;
    ts->users_generation              = 1;
    ts->users                         = memoryAllocateAligned(sizeof(*ts->users), 32);
    ts->sync_baseline_users           = memoryAllocateAligned(sizeof(*ts->sync_baseline_users), 32);
    twfRequire(usersCreate(ts->users) && usersCreate(ts->sync_baseline_users), "first-use tables");
    cJSON *json = cJSON_Parse("[{\"id\":42,\"password\":\"first-use-capacity\"}]");
    twfRequire(usersFeedJsonRequiredIds(ts->users, json) && usersCopy(ts->sync_baseline_users, ts->users),
               "first-use account fixture");
    cJSON_Delete(json);
    user_t *user = usersLookupByIdentifier(ts->users, 42);
    userInstallClientClock(user, 100000, 100000, 100000);
    openAuthenticated(ts);
    ts->users_loaded = ts->clock_loaded = true;
    ts->pull_requested = ts->pull_required = false;
    memset(ts->accounting_epoch, 'a', 64);
    twfRequire(authTestSendPing(client), "first-use capacity Ping");
    const uint32_t      ping   = last_id;
    const user_handle_t handle = {.user_id = 42, .generation = 1};
    for (unsigned i = 0; i < 20; ++i)
    {
        twfRequire(authenticationclientUserAddTraffic(client, &handle, 1, 0), "first-use traffic");
        pump(1);
        twfRequire(ts->first_usage_push_requested && ts->first_usage_push_deferred &&
                       user->runtime.first_usage_push_requested && ! tunnelWakePending(&ts->progress_timer) &&
                       sends == 1,
                   "pending capacity reset first-use latches or repeatedly scheduled work");
    }
    reply(25, ping, true);
    twfRequire(sends == 2 && last_type == kAuthenticationClientRequestTypePushUserStats &&
                   ts->pending_entries_count == 1 && ts->pending_entries[0].delta.u == 20,
               "Pong needed another packet to continue first-use reporting");
    teardown();
}

static void testLiveWindows(void)
{
    authenticationclient_tstate_t *ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = false;
    ts->users_loaded = ts->clock_loaded = true;
    ts->request_timeout_ms              = 0;
    ts->users                           = memoryAllocateAligned(sizeof(*ts->users), 32);
    ts->activity                        = userActivityTrackerCreate();
    twfRequire(ts->activity != NULL && usersCreate(ts->users), "live tables");
    cJSON *json = cJSON_Parse("[{\"id\":42,\"membership\":3,\"password\":\"sample\"}]");
    twfRequire(usersFeedJsonRequiredIds(ts->users, json), "live account");
    cJSON_Delete(json);
    user_t *user = usersLookupByIdentifier(ts->users, 42);
    userActivityAttach(ts->activity, user);
    ts->live_interval_ms = 0;
    twfRequire(authenticationclientLiveSession(client, 5170, 500, 100000) && ! tunnelWakePending(&ts->live.timer),
               "explicitly disabled measurements armed a timer");
    ts->live_interval_ms = 300;
    twfRequire(authenticationclientLiveSession(client, 5170, 500, 100000) && ! tunnelWakePending(&ts->live.timer),
               "unusable grid prevented billing or sent incompatible windows");
    ts->live_interval_ms = UINT32_MAX;
    twfRequire(authenticationclientLiveSession(client, 5170, 500, 100000), "server measurement grid refused");
    discard userAccountTrafficScaled(user, 0, 999, 2000, 0, NULL);
    pump(330);
    twfRequire(sends == 0, "offline traffic or partial startup window emitted as live");
    discard userAccountTrafficScaled(user, 7, 11, 2000, 0, NULL);
    ts->push_in_flight = true;
    pump(499);
    twfRequire(sends == 0, "measurement ended before grid boundary");
    pump(1);
    twfRequire(sends == 1 && last_type == kAuthenticationRequestTypeLive && ts->push_in_flight,
               "billing acknowledgement gated live measurement");
    cJSON *rows = cJSON_GetObjectItemCaseSensitive(last_live, "rows");
    cJSON *row  = cJSON_GetArrayItem(rows, 0);
    twfRequire(cJSON_GetArraySize(rows) == 1 && cJSON_GetArraySize(row) == 7 &&
                   strcmp(cJSON_GetArrayItem(row, 2)->valuestring, "7") == 0 &&
                   strcmp(cJSON_GetArrayItem(row, 3)->valuestring, "11") == 0 &&
                   strcmp(cJSON_GetObjectItemCaseSensitive(last_live, "end")->valuestring, "6000") == 0 &&
                   cJSON_GetObjectItemCaseSensitive(last_live, "elapsed")->valueint == 500,
               "measurement included pre-session bytes, reversed directions, or used charged totals");
    reply_type = kAuthenticationClientResponseTypeOk;
    reply(25, last_id, true);
    twfRequire(ts->pending_count == 0 && ts->push_in_flight, "sample reply settled billing or leaked pending work");
    ts->push_in_flight = false;
    tunnelHoldPressure(transport, ts->control_line, true);
    discard userAccountTrafficScaled(user, 5, 6, 2000, 0, NULL);
    pump(500);
    twfRequire(sends == 1 && ts->live.pending && ts->live.count == 1, "paused sample escaped");
    pump(500);
    twfRequire(sends == 1 && ts->live.pending && ts->live.count == 0, "stale sample not replaced");
    tunnelReleaseInput(transport, ts->control_line, true);
    pump(0);
    twfRequire(sends == 2 && cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(last_live, "rows")) == 0 &&
                   strcmp(cJSON_GetObjectItemCaseSensitive(last_live, "seq")->valuestring, "3") == 0,
               "resume emitted a stale spike or failed to signal an empty window");
    ts->max_pending_requests = 1;
    const uint32_t stale     = last_id;
    discard        userAccountTrafficScaled(user, 40, 50, 2000, 0, NULL);
    pump(1000);
    twfRequire(sends == 2 && ts->pending_count == 0 && authTestSendPing(client),
               "missed boundary replayed traffic or retained a stale sample in the last pending slot");
    reply(25, stale, true);
    twfRequire(ts->pending_count == 1, "late measurement reply retired a reliable request");
    reply_type = kAuthenticationClientResponseTypePong;
    reply(25, last_id, true);
    finish_payload = true;
    pump(500);
    twfRequire(sends == 4 && ts->control_line == NULL && ! tunnelWakePending(&ts->live.timer) &&
                   ! tunnelWakePending(&ts->live.continuation) && ts->live.rows == NULL,
               "synchronous Finish left a measurement job attached");
    teardown();
}

static void queueLargeWindow(authenticationclient_live_t *live)
{
    /* A synthetic cut keeps the boundary check independent of credential cost. */
    live->count = kAuthenticationMaxBatchEntries + 1U;
    live->rows  = memoryCalloc(live->count, sizeof(*live->rows));
    for (size_t i = 0; i < live->count; ++i)
        live->rows[i] = (user_live_sample_t) {.id          = UINT64_MAX - i,
                                              .membership  = UINT64_MAX,
                                              .raw         = {UINT64_MAX, UINT64_MAX},
                                              .ips         = UINT32_MAX,
                                              .connections = UINT32_MAX};
    ++live->sequence;
    live->elapsed_ms = 250;
    live->pending    = true;
    authenticationclientResumeSync(client);
    discard wloopProcessEvents(env.loop, 0);
}

static void testMultipartLiveWindow(void)
{
    authenticationclient_tstate_t *ts = setup();
    openAuthenticated(ts);
    ts->pull_requested = ts->pull_required = false;
    ts->max_pending_requests               = 2;
    ts->live_interval_ms                   = 250;
    twfRequire(authenticationclientLiveSession(client, 5170, 500, 100000) && ts->live.interval_ms == 250,
               "compatible faster grid refused");
    authenticationclient_live_t *live = &ts->live;
    queueLargeWindow(live);
    twfRequire(sends == 1 && live->position == kAuthenticationMaxBatchEntries &&
                   cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(last_live, "rows")) ==
                       kAuthenticationMaxBatchEntries &&
                   cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(last_live, "last")),
               "first sample part did not yield at the row limit");
    tunnelHoldPressure(transport, ts->control_line, true);
    reply_type = kAuthenticationClientResponseTypeOk;
    reply(25, last_id, true);
    pump(1);
    twfRequire(sends == 1 && live->pending && ! tunnelWakePending(&live->continuation),
               "paused continuation wrote or kept polling");
    tunnelReleaseInput(transport, ts->control_line, true);
    pump(0);
    twfRequire(sends == 2 && ! live->pending && live->rows == NULL &&
                   cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(last_live, "rows")) == 1 &&
                   cJSON_GetObjectItemCaseSensitive(last_live, "part")->valueint == 1 &&
                   cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(last_live, "last")),
               "resume lost or repeated the final sample part");
    reply(25, last_id, true);
    static const char *const errors[] = {"live-resource-limit", "invalid-live-window", "invalid-live-part"};
    for (size_t i = 0; i < ARRAY_SIZE(errors); ++i)
    {
        queueLargeWindow(live);
        twfRequire(live->pending && tunnelWakePending(&live->continuation), "refusal fixture missing second part");
        errorReply((const uint8_t *) errors[i], (uint32_t) strlen(errors[i]));
        twfRequire(ts->authenticated && ts->pending_count == 0 && tunnelWakePending(&live->timer) && ! live->pending &&
                       live->rows == NULL && ! tunnelWakePending(&live->continuation),
                   "rejected measurement retained a partial sample or interrupted reliable traffic");
    }
    live->pending = true;
    authenticationclientResumeSync(client);
    twfRequire(tunnelWakePending(&live->continuation), "shutdown fixture did not queue a sample");
    teardown();
}

static void testAdmissionClosesBeforeNodeQuiesce(void)
{
    for (unsigned mode = 0; mode < 5; ++mode)
    {
        authenticationclient_tstate_t *ts          = setup();
        wtimer_t                      *reset_timer = NULL;
        if (mode == 0)
        {
            openAuthenticated(ts);
            twfRequire(authTestSendPing(client), "shutdown deadline fixture");
            tunnelWakeCancel(&ts->request_timer);
        }
        else if (mode == 3)
        {
            authenticationclientScheduleReconnect(client);
            reset_timer = ts->reconnect_timer;
            twfRequire(reset_timer != NULL, "shutdown reset fixture");
        }
        workerMessagesCloseAdmission(&env.worker);
        twfRequire(wloopRequestQuiesce(env.loop) && ! ts->stopping, "shutdown request fixture");
        wloopBeginQuiesce(env.loop);
        if (mode == 0)
            authenticationclientUpdateRequestTimer(client);
        else if (mode == 1 || mode == 2)
        {
            ts->reconnect_interval_ms = mode == 1 ? 0 : 5000;
            authenticationclientScheduleReconnect(client);
        }
        else if (mode == 3)
        {
            authenticationclientReconnectTimerCallback(reset_timer);
            wtimerDelete(reset_timer);
        }
        else
        {
            ts->pull_interval_ms = 1000;
            twfRequire(! authenticationclientStartSyncTimer(client), "closed admission armed sync timer");
        }
        twfRequire(! tunnelWakePending(&ts->request_timer) && ts->reconnect_timer == NULL &&
                       ! ts->reconnect_work_pending,
                   "closed admission retained a required callback root");
        teardown();
    }
}

int main(void)
{
    twfSetCase("authenticationclient request and reconnect progress");
    twfRequire(createNetworkLogger(NULL, false) != NULL, "logger setup failed");
    twfRequire(userTestRuntimeInitialize(), "user runtime initialization failed");
    testRepeatedSyncBackoff();
    testCredentialRejectionBackoff();
    testFirstUseWaitsForPendingCapacity();
    testLiveWindows();
    testMultipartLiveWindow();
    testAdmissionClosesBeforeNodeQuiesce();
    testForeignReconnectRefusal();
    testControlLineWake();
    testControlGenerationReplacement();
    testRetryProgress();
    testDeadlinesAndMalformed();
    testPullFromTransport();
    testExpiredControlLine();
    testPausedProgress();
    testPendingCapacityProgress();
    testRefusalClassificationAndDiagnostics();
    testOwnedAuthenticateCleanup();
    userTestRuntimeCleanup();
    networkloggerDestroy();
    return 0;
}
