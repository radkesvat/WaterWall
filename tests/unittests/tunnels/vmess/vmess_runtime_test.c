/* Real VMess parser/crypto/authentication with mock neighboring tunnels and a
 * real event-worker loop. Independent V2Ray-format vectors fix the wire input;
 * only wall time is fixed to their timestamp. Cases cover split parsing,
 * reentry, close during response delivery, auth cancellation/deadline, fallback
 * source Finish, UDP backend recreation, full-budget record batches, partial-body
 * accounting and queue refusal. Check the service and independent wire
 * lifetimes across nested Est/output, partial records, startup and worker Stop.
 * CTest:
 * waterwall.vmess_runtime_unit in both Debug and Release. */
#define kTunnelStateSize kAuthenticationFixtureTunnelStateSize
#define kLineStateSize   kAuthenticationFixtureLineStateSize
#include "AuthenticationClient/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize
#include "VmessServer/auth.h"
#include "VmessServer/internal.h"
#include "application_shutdown.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"
#define TWF_CUSTOM_PROCESS_API_WRAPS
#include "fixtures/protocols/est_backend_probe.h"
#include "fixtures/protocols/proxy_deadline.h"
#include "fixtures/worker_shutdown.h"
#undef TWF_CUSTOM_PROCESS_API_WRAPS
#include "loggers/network_logger.h"

#include "vectors.h"

typedef vmessserver_tstate_t proxy_server_state_t;
#include "fixtures/protocols/proxy_server_topology.h"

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

static bool     refuse_message_wakeup;
static unsigned refused_message_wakeups;
bool            __real_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool            __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool            __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event)
{
    if (refuse_message_wakeup)
    {
        ++refused_message_wakeups;
        return false;
    }
    return __real_wloopPostEvent(loop, event);
}

static master_pool_t *message_master;
static tunnel_t      *refresh_auth;
static size_t         refresh_trials;

wcrypto_status_t __real_vmessAuthIdCheck(vmess_auth_id_ctx_t *ctx, const vmess_prepared_key_t *key,
                                         const uint8_t auth_id[16], uint64_t now, uint64_t *timestamp);
wcrypto_status_t __wrap_vmessAuthIdCheck(vmess_auth_id_ctx_t *ctx, const vmess_prepared_key_t *key,
                                         const uint8_t auth_id[16], uint64_t now, uint64_t *timestamp);
wcrypto_status_t __wrap_vmessAuthIdCheck(vmess_auth_id_ctx_t *ctx, const vmess_prepared_key_t *key,
                                         const uint8_t auth_id[16], uint64_t now, uint64_t *timestamp)
{
    const wcrypto_status_t result = __real_vmessAuthIdCheck(ctx, key, auth_id, now, timestamp);
    if (refresh_auth != NULL && ++refresh_trials == 1)
    {
        authenticationclient_tstate_t *state = tunnelGetState(refresh_auth);
        /* Real table mutation during a trial also verifies that candidate crypto
         * holds neither AuthenticationClient nor users collection locks. */
        mutexLock(&state->control_mutex);
        rwlockWriteLock(&state->users_lock);
        user_t user;
        char   uuid[kWwUuidCanonicalStringLen + 1U];
        wwUuidToCanonicalString(vector_uuid, uuid);
        twfRequire(userCreate(&user, uuid), "refresh UUID construction failed");
        userSetId(&user, 42);
        twfRequire(usersAddUser(state->users, &user), "refresh UUID insertion failed");
        userDestroy(&user);
        const uint64_t next_generation = atomicLoadU64(&state->users_generation) + 1;
        usersLookupByIdentifier(state->users, 42)->runtime.identity_generation_floor = next_generation;
        atomicStoreU64(&state->users_generation, next_generation);
        rwlockWriteUnlock(&state->users_lock);
        mutexUnlock(&state->control_mutex);
        memorySecureZero(uuid, sizeof(uuid));
    }
    return result;
}

int __wrap_gettimeofday(struct timeval *value, void *zone);
int __wrap_gettimeofday(struct timeval *value, void *zone)
{
    discard zone;
    value->tv_sec  = 1700000000;
    value->tv_usec = 0;
    return 0;
}

static void pump(est_fixture_t *f, unsigned milliseconds)
{
    const uint64_t end = getHRTimeUs() + (uint64_t) milliseconds * 1000;
    do
    {
        discard wloopProcessEvents(f->env.loop, 1);
    } while (getHRTimeUs() < end);
}

/* Only fixture roots run the worker. A received Finish can retire a
 * backend while an earlier handoff or a parser continuation still waits. */
static void settle(est_fixture_t *f)
{
    wloop_t *loop = f->env.loop;
    for (unsigned i = 0; ! list_empty(&loop->deferred) || ! list_empty(&loop->deferred_ready); ++i)
    {
        twfRequire(i < 256, "VMess owner continuations did not settle");
        twfRequire(wloopProcessEvents(loop, 0) >= 0, "VMess worker turn failed");
    }
}

static input_result_t closeEndpoint(tunnel_t *self, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    tunnelCloseFrom(self, line);
    return kInputReady;
}

/* Use the wire endpoint's tagged payload to inject source loss. A
 * service cannot close its neighbor's slot from another line. */
static void requestWireClose(est_fixture_t *f)
{
    f->prev->fnPayloadU = closeEndpoint;
    tunnelUpstreamPayload(f->prev, f->line, estBytes(f->line, "", 0));
}

static line_t *retiring_service;
static void    checkServiceRetired(est_fixture_t *f)
{
    twfRequire(retiring_service && ! lineIsAlive(retiring_service), "service retirement did not settle");
    twfRequireLineStateZeroed(retiring_service, f->node, "finished service retained its state");
    twfRequire(((vmessserver_tstate_t *) tunnelGetState(f->node))->owned_backends[0] == NULL,
               "service Finish left an inventory entry");
    twfReleaseObservedLine(retiring_service);
    retiring_service = NULL;
}

static void waitInitialized(est_fixture_t *f)
{
    const uint64_t end = getHRTimeUs() + 1000000;
    while (lineIsAlive(f->line) && f->init_count == 0 && getHRTimeUs() < end)
        discard wloopProcessEvents(f->env.loop, 1);
    twfRequire(f->init_count == 1, "VMess did not initialize the selected branch");
}

static void setupServer(est_fixture_t *f, uint32_t timeout_ms, bool final_relay)
{
    tunnel_t *head = NULL;
    if (final_relay)
    {
        estFixtureBegin(f);
        head = tunnelCreate(NULL, 0, 0);
        twfRequire(head != NULL, "failed to create the final-input source");
        estFixtureBindNodeFrom(f, tunnelCreate(NULL, sizeof(vmessserver_tstate_t), sizeof(vmessserver_lstate_t)), head);
    }
    else
        estFixtureSetup(f, sizeof(vmessserver_tstate_t), sizeof(vmessserver_lstate_t));
    message_master = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(message_master);
    GSTATE.masterpool_messages = message_master;
    mutexInit(&f->env.worker.control_mutex);
    workerMessagesInit(&f->env.worker);
    twfRequire(workerMessagesOpenAdmission(&f->env.worker), "worker message admission failed");
    f->env.loop->status      = WLOOP_STATUS_RUNNING;
    estProbeBackends(f);
    f->node->fnInitU         = vmessserverTunnelUpstreamInit;
    f->node->fnPayloadU      = vmessserverTunnelUpstreamPayload;
    f->node->fnFinishU       = vmessserverTunnelUpstreamFinish;
    f->node->fnEstD            = vmessserverTunnelDownstreamEst;
    f->node->onLineCleanup   = vmessserverCleanup;
    f->node->onProtocolProgress = vmessserverProgress;
    f->node->fnPayloadD         = vmessserverTunnelDownstreamPayload;
    f->node->onRetryUpstream    = vmessserverFallbackTask;
    f->node->onRetryDownstream = vmessserverUdpWritable;
    vmessserver_tstate_t *ts = tunnelGetState(f->node);
    ts->users                = memoryAllocateZero(sizeof(*ts->users));
    memoryCopy(ts->users[0].uuid, vector_uuid, sizeof(vector_uuid));
    ts->users[0].username           = stringDuplicate("vmess-fixture");
    ts->user_count                  = 1;
    ts->allow_connect               = true;
    ts->allow_udp                   = true;
    ts->allowed_security            = kVmessServerSecurityAll;
    ts->send_termination            = true;
    ts->packetaddr                  = true;
    ts->packetaddr_max_destinations = 2;
    ts->owned_backends              = memoryAllocateZero(sizeof(*ts->owned_backends));
    ts->handshake_timeout_ms        = timeout_ms;
    ts->auth_max_pending            = 8;
    ts->auth_pending_max_bytes      = 4U * 1024U * 1024U;
    ts->auth_cache_max_bytes        = 4U * 1024U * 1024U;
    ts->replay_max_entries          = 64;
    ts->replay                      = vmessReplayCreate(ts->replay_max_entries);
    ts->auth                        = vmessserverAuthCreate(f->node);
    twfRequire(ts->auth != NULL, "VMess authentication runtime creation failed");
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(head ? head : f->prev, f->line);
}

static void setup(est_fixture_t *f, uint32_t timeout_ms)
{
    setupServer(f, timeout_ms, false);
}

static void quiesceServer(est_fixture_t *f)
{
    vmessserverAuthOnQuiesceRequest(f->node);
    twfBeginWorkerQuiesce(&f->env.worker);
    vmessserverAuthOnWorkerQuiesce(f->node, 0);
}

static void drainServer(est_fixture_t *f)
{
    twfDrainWorkerDispatch(&f->env.worker);
    vmessserverAuthOnWorkerStop(f->node, 0);
}

static void closeFixture(est_fixture_t *f)
{
    tunnel_t *head = f->prev->prev;
    if (lineIsAlive(f->line))
        tunnelCloseFrom(head ? head : f->prev, f->line);
    if (f->env.worker.dispatch.phase != kDispatchDraining)
    {
        quiesceServer(f);
        drainServer(f);
    }
    vmessserver_tstate_t *ts = tunnelGetState(f->node);
    vmessserverAuthDestroy(ts->auth);
    ts->auth = NULL;
    vmessReplayDestroy(ts->replay);
    ts->replay = NULL;
    memoryFree(ts->users[0].username);
    memoryFree(ts->users);
    ts->users = NULL;
    twfRequire(ts->owned_backends[0] == NULL, "owned backend survives shutdown");
    memoryFree(ts->owned_backends);
    nodeApiUnregister(f->node);
    workerMessagesDestroy(&f->env.worker);
    mutexDestroy(&f->env.worker.control_mutex);
    GSTATE.masterpool_messages = NULL;
    masterpoolMakeEmpty(message_master);
    masterpoolDestroy(message_master);
    message_master = NULL;
    twfRequireLineStateZeroed(f->line, f->node, "VMess line state survives owner Finish");
    estFixtureDestroy(f);
    if (head)
        tunnelDestroy(head);
}

static void sendBytes(est_fixture_t *f, const void *bytes, size_t size)
{
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, bytes, size));
}

static void closeAuthMessageGate(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    discard   arg2;
    discard   arg3;
    worker_t *worker = worker_ptr;
    twfRequire(requestProgramShutdown(0), "clean auth shutdown request failed");
    if (arg1 != NULL)
        refuse_message_wakeup = true;
    else
        workerMessagesCloseAdmission(worker);
}

static void authenticationMessageRefusal(void)
{
    static const char *cases[] = {"VMess pump admission closes before loop phase",
                                  "VMess builder admission closes during an admitted pump",
                                  "VMess pump enqueue failure escalates clean shutdown",
                                  "VMess coalesced builder survives successor wake failure"};
    for (unsigned mode = 0; mode < ARRAY_SIZE(cases); ++mode)
    {
        twfSetCase(cases[mode]);
        refused_message_wakeups     = 0;
        const bool    builder       = (mode & 1U) != 0;
        const bool    refuse_wakeup = (mode & 2U) != 0;
        est_fixture_t f;
        setup(&f, 1000);
        condmutexInit(&f.env.worker.control_condition_mutex);
        condvarInit(&f.env.worker.control_condition);
        GSTATE.application_shutdown = applicationShutdownCreate();
        allow_controller_shutdown   = true;
        twfRequire(GSTATE.application_shutdown != NULL, "auth shutdown controller setup failed");
        void *failure = refuse_wakeup ? &f : NULL;
        if (builder)
        {
            /* The first captured task changes admission. The following auth
             * pump still runs in this admitted turn and requests its builder. */
            twfRequire(sendWorkerMessageForceQueueWithCleanup(0, closeAuthMessageGate, NULL, failure, NULL, NULL) ==
                           kWorkerMessageSubmitAccepted,
                       "auth gate-change task was refused");
        }
        else
        {
            closeAuthMessageGate(&f.env.worker, failure, NULL, NULL);
        }
        sendBytes(&f, vector_request, sizeof(vector_request));
        if (builder)
            discard wloopProcessEvents(f.env.loop, 0);
        refuse_message_wakeup = false;
        twfRequire(! wloopIsQuiescing(f.env.loop), "auth refusal fixture passed the effective checkpoint");
        twfRequire(refused_message_wakeups == (refuse_wakeup ? 1U : 0U),
                   "wake-refusal scenario did not attempt the expected post");
        /* A builder queued by this captured pump coalesces into the successor
         * batch. Refusing that later wake retains accepted work via deferral;
         * only a refused initial pump post rolls its submission back. */
        const bool rejected_enqueue = refuse_wakeup && ! builder;
        twfRequire(applicationShutdownGetExitCode() == (rejected_enqueue ? 1 : 0),
                   "auth admission closure or accepted wake retry changed failure classification");
        if (builder && refuse_wakeup)
            twfRequire(! list_empty(&f.env.loop->deferred), "accepted builder lost its deferred wake retry");
        twfRequire(f.init_count == 0, "refused auth work initialized a service branch");
        allow_controller_shutdown = false;
        applicationShutdownDestroy();
        GSTATE.application_shutdown = NULL;
        contvarDestroy(&f.env.worker.control_condition);
        condmutexDestroy(&f.env.worker.control_condition_mutex);
        closeFixture(&f);
    }
}

static void sendRequest(est_fixture_t *f, bool udp)
{
    sendBytes(f, udp ? vector_request_udp : vector_request, udp ? sizeof(vector_request_udp) : sizeof(vector_request));
    waitInitialized(f);
}

static line_t *tcpService(est_fixture_t *f)
{
    vmessserver_lstate_t *wire    = lineGetState(f->line, f->node);
    line_t               *service = wire->tcp_service_line;
    twfRequire(service != NULL && service != f->line && lineIsAlive(service), "TCP service association missing");
    vmessserver_lstate_t *state = lineGetState(service, f->node);
    twfRequire(state->line_kind == kVmessServerLineKindTcpService && state->client_line == f->line,
               "TCP service role or reciprocal association changed");
    return service;
}

static void finishServiceDuringResponse(est_fixture_t *f)
{
    line_t *service = tcpService(f);
    twfRequire(! retiring_service, "double service close in fixture");
    retiring_service = service;
    lineRef(service);
    /* A resolved signal reaches the real service endpoint after replies
     * it has already submitted. Its own close travels toward the creator. */
    f->next->fnPayloadD = closeEndpoint;
    tunnelDownstreamPayload(f->next, service, estBytes(service, "", 0));
    twfRequire(lineRunnableEventCount(service) && tcpService(f) == service && lineIsAlive(f->line),
               "service close ran inside the wire callback");
}

/* Inspect actual peer bytes. The writer may already have sealed EOF
 * while an earlier record is still crossing the dispatcher. */
static bool readResponseAtCounter(est_fixture_t *f, const uint8_t *expected, size_t size, uint32_t counter)
{
    twfRequire(f->down_len >= sizeof(vector_response), "VMess response header missing");
    twfRequire(memoryCompare(f->down, vector_response, sizeof(vector_response)) == 0,
               "VMess response header differs from independent vector");
    uint8_t key[16], iv[16];
    twfRequire(vmessResponseKeys(vector_key, vector_iv, key, iv) == kWCryptoOk, "response keys failed");
    vmess_body_ctx_t decoder = {0};
    twfRequire(vmessBodyInit(&decoder,
                             key,
                             iv,
                             VMESS_SECURITY_AES128_GCM,
                             VMESS_OPTION_CHUNK | VMESS_OPTION_MASK | VMESS_OPTION_PADDING,
                             kVmessCmdTcp,
                             false,
                             kVmessCounterWrap) == kWCryptoOk,
               "response decoder failed");
    decoder.counter = counter;
    uint8_t actual[512];
    size_t  actual_size = 0, cursor = sizeof(vector_response);
    bool    ended = false;
    while (cursor < f->down_len)
    {
        size_t   prefix      = vmessBodyLengthSize(&decoder);
        uint32_t body_length = 0;
        twfRequire(prefix <= f->down_len - cursor, "partial response length");
        twfRequire(vmessBodyLengthOpen(&decoder, f->down + cursor, prefix, &body_length) == kWCryptoOk,
                   "response length invalid");
        cursor += prefix;
        twfRequire(body_length <= f->down_len - cursor, "partial response body");
        size_t received = 0;
        twfRequire(vmessBodyOpen(&decoder,
                                 f->down + cursor,
                                 body_length,
                                 actual + actual_size,
                                 sizeof(actual) - actual_size,
                                 &received,
                                 &ended) == kWCryptoOk,
                   "response authentication failed");
        cursor += body_length;
        actual_size += received;
        twfRequire(! ended || cursor == f->down_len, "output follows the termination record");
    }
    if (expected)
        twfRequire(actual_size == size && memoryCompare(actual, expected, size) == 0,
                   "response body lost FIFO order or bytes");
    vmessBodyDestroy(&decoder);
    return ended;
}

static unsigned pending_controls;
static line_t  *queued_service;

static input_result_t completeRequestFromOwner(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    est_fixture_t *f = estContext(owner);
    for (unsigned i = 0; i < pending_controls; ++i)
        tunnelDownstreamEst(owner, line);
    tunnelNextUpstreamPayload(owner, line, buf);
    vmessserver_lstate_t *wire = lineGetState(line, f->node);
    queued_service             = wire->tcp_service_line;
    twfRequire(queued_service && ! f->init_count && lineTunnelIsAttached(queued_service, f->node) &&
                   ! lineTunnelIsAttached(queued_service, f->next),
               "queued service attached inside the wire callback");
    lineRef(queued_service);
    vmessserver_lstate_t       *service = lineGetState(queued_service, f->node);
    const vmessserver_tstate_t *ts      = tunnelGetState(f->node);
    twfRequire(service->client_line == line && ts->owned_backends[0] == service &&
                   lineGetAuthenticatedPassword(queued_service) != NULL &&
                   lineGetDestinationAddressContext(queued_service)->port == wire->request.port,
               "pending service lacked its reservation, target or identity");
    return kInputReady;
}

static void rejectQueuedService(est_fixture_t *f, line_t *service)
{
    tunnelCloseFrom(f->next, service);
}

static void queuedServiceInit(void)
{
    const unsigned fills[] = {
        kTunnelDispatchQuantum - 1, kTunnelDispatchQuantum, kTunnelDispatchQuantum + 1, 4 * kTunnelDispatchQuantum + 1};
    for (unsigned i = 0; i <= ARRAY_SIZE(fills); ++i)
    {
        est_fixture_t f;
        setup(&f, 1000);
        const bool reject = i == ARRAY_SIZE(fills);
        if (reject)
            f.on_init = rejectQueuedService;
        /* Authenticate the 16-byte prefix independently so the final
         * header and first record arrive in the owner's next traversal. */
        sendBytes(&f, vector_request, 16);
        vmessserver_lstate_t *wire     = lineGetState(f.line, f.node);
        const uint64_t        deadline = getHRTimeUs() + 1000000;
        while (wire->auth_result == kVmessServerAuthPending && getHRTimeUs() < deadline)
            discard wloopProcessEvents(f.env.loop, 1);
        twfRequire(wire->auth_result == kVmessServerAuthMatched && ! f.init_count,
                   "prefix did not identify the request");
        tunnelHoldPressure(f.prev, f.line, false);
        uint8_t input[sizeof(vector_request) - 16 + sizeof(vector_frame_3_13_0)];
        memoryCopy(input, vector_request + 16, sizeof(vector_request) - 16);
        memoryCopy(input + sizeof(vector_request) - 16, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
        f.prev->fnEstD     = estFlow;
        f.prev->fnPayloadU = completeRequestFromOwner;
        pending_controls   = reject ? kTunnelDispatchQuantum : fills[i];
        queued_service     = NULL;
        tunnelUpstreamPayload(f.prev, f.line, estBytes(f.line, input, sizeof(input)));
        twfRequire(f.init_count == 1, "wire backlog delayed service Init");
        if (! reject)
            twfRequire(lineRunnableEventCount(f.line) && f.pause_count == 1 && f.up_len == 11,
                       "unrelated wire controls delayed the saved Pause or authenticated input");
        settle(&f);
        if (reject)
            twfRequire(! lineIsAlive(f.line) && ! f.pause_count && ! f.up_len,
                       "a service rejecting Init received queued pressure or plaintext");
        else
        {
            twfRequire(f.pause_count == 1 && f.up_len == 11 && memoryCompare(f.up, "Hello VMess", 11) == 0 &&
                           ! f.est_count,
                       "queued startup lost pressure, payload or waited for Est");
            tunnelCloseFrom(f.prev, f.line);
        }
        twfReleaseObservedLine(queued_service);
        queued_service = NULL;
        closeFixture(&f);
    }
}

static void verifyResponseAtCounter(est_fixture_t *f, const uint8_t *expected, size_t size, bool expected_eof,
                                    uint32_t counter)
{
    twfRequire(readResponseAtCounter(f, expected, size, counter) == expected_eof,
               "unexpected termination record count");
}

static void verifyResponse(est_fixture_t *f, const uint8_t *expected, size_t size, bool expected_eof)
{
    verifyResponseAtCounter(f, expected, size, expected_eof, 0);
}

static void splitParser(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    for (size_t i = 0; i < sizeof(vector_request); ++i)
    {
        sendBytes(&f, vector_request + i, 1);
        pump(&f, 1);
        if (i + 1 < sizeof(vector_request))
            twfRequire(f.init_count == 0, "partial encrypted header opened the target");
    }
    waitInitialized(&f);
    for (size_t i = 0; i < sizeof(vector_frame_3_13_0); ++i)
        sendBytes(&f, vector_frame_3_13_0 + i, 1);
    twfRequire(f.up_len == 11 && memoryCompare(f.up, "Hello VMess", 11) == 0,
               "split VMess record did not decode exactly once");
    closeFixture(&f);
}

static void nestedResponse(est_fixture_t *f, line_t *line)
{
    discard line;
    f->on_down = NULL;
    line_t *service = tcpService(f);
    tunnelPrevDownstreamPayload(f->next, service, estBytes(service, "Y", 1));
}

static void nestedInit(est_fixture_t *f, line_t *line)
{
    tunnelPrevDownstreamPayload(f->next, line, estBytes(line, "X", 1));
    sendBytes(f, vector_frame_3_13_1, sizeof(vector_frame_3_13_1));
    tunnelPrevDownstreamEst(f->next, line);
}

static void reentrantInitAndResponse(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    f.on_init = nestedInit;
    f.on_down = nestedResponse;
    uint8_t request[sizeof(vector_request) + sizeof(vector_frame_3_13_0)];
    memoryCopy(request, vector_request, sizeof(vector_request));
    memoryCopy(request + sizeof(vector_request), vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
    sendBytes(&f, request, sizeof(request));
    waitInitialized(&f);
    twfRequire(f.up_len == 42 && memoryCompare(f.up, "Hello VMess", 11) == 0, "nested input overtook first body");
    for (unsigned i = 0; i < 31; ++i)
        twfRequire(f.up[11 + i] == i, "nested body changed byte order");
    twfRequire(f.est_count == 1, "transport Est was lost or duplicated");
    verifyResponse(&f, (const uint8_t *) "XY", 2, false);
    closeFixture(&f);
}

static void finishDuringResponse(est_fixture_t *f, line_t *line)
{
    discard line;
    f->on_down = NULL;
    finishServiceDuringResponse(f);
}

static void closeDuringResponseDelivery(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, false);
    f.on_down = finishDuringResponse;
    tunnelPrevDownstreamPayload(f.next, tcpService(&f), estBytes(f.line, "X", 1));
    settle(&f);
    checkServiceRetired(&f);
    twfRequire(! lineIsAlive(f.line), "Finish during response delivery left the owner alive");
    twfRequire(f.up_finish_count == 0 && f.down_finish_count == 1, "Finish reflected toward its sender");
    verifyResponse(&f, (const uint8_t *) "X", 1, true);
    closeFixture(&f);
}

static unsigned terminal_handoffs;

static void countNextPermission(tunnel_t *t, line_t *line)
{
    discard line;
    ++estContext(t)->pause_count;
}

static void terminalPressure(est_fixture_t *f, line_t *line)
{
    const vmessserver_tstate_t *ts = tunnelGetState(f->node);
    if (! readResponseAtCounter(f, NULL, 0, ts->counter_policy == kVmessCounterStrict ? UINT16_MAX - 1 : 0))
        return;
    ++terminal_handoffs;
    tunnelHoldPressure(f->prev, line, false);
    tunnelReleaseInput(f->prev, line, false);
    tunnelHoldPressure(f->prev, line, false);
    tunnelReleaseInput(f->prev, line, false);
    sendBytes(f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
}

static void queueReplyThenFinishFromEst(est_fixture_t *f, line_t *line)
{
    f->on_est = NULL;
    line_t *service = tcpService(f);
    tunnelPrevDownstreamPayload(f->next, service, estBytes(service, "X", 1));
    finishServiceDuringResponse(f);
    /* The sender's direction is closed even while its accepted reply waits. */
    tunnelHoldPressure(f->prev, line, false);
    tunnelReleaseInput(f->prev, line, false);
    sendBytes(f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
}

static void queueReplyThenFinishFromPayload(est_fixture_t *f, line_t *line)
{
    discard line;
    f->on_down = terminalPressure;
    line_t *service = tcpService(f);
    tunnelPrevDownstreamPayload(f->next, service, estBytes(service, "Y", 1));
    finishServiceDuringResponse(f);
}

static void finishDrainsAcceptedReplies(void)
{
    for (unsigned nested_payload = 0; nested_payload < 2; ++nested_payload)
    {
        est_fixture_t f;
        setup(&f, 1000);
        sendRequest(&f, false);
        terminal_handoffs = 0;
        est_backend_blocked = countNextPermission;
        est_backend_ready   = countNextPermission;
        if (nested_payload)
        {
            f.on_down = queueReplyThenFinishFromPayload;
            tunnelPrevDownstreamPayload(f.next, tcpService(&f), estBytes(f.line, "X", 1));
        }
        else
        {
            f.on_down = terminalPressure;
            f.on_est  = queueReplyThenFinishFromEst;
            tunnelPrevDownstreamEst(f.next, tcpService(&f));
        }
        settle(&f);
        checkServiceRetired(&f);
        twfRequire(! lineIsAlive(f.line), "independent response completion left its wire owner alive");
        twfRequire(f.up_finish_count == 0 && f.down_finish_count == 1,
                   "service completion reflected or closed the wire owner more than once");
        twfRequire(f.pause_count == 0 && f.up_len == 0, "response completion or EOF handoff called the dead service");
        twfRequire(terminal_handoffs == 1, "service completion did not emit exactly one terminal frame");
        verifyResponse(&f, (const uint8_t *) "XY", nested_payload ? 2 : 1, true);
        closeFixture(&f);
    }
}

static void verifyServiceInitContext(est_fixture_t *f, line_t *service)
{
    vmessserver_lstate_t *wire  = lineGetState(f->line, f->node);
    vmessserver_lstate_t *state = lineGetState(service, f->node);
    vmessserver_tstate_t *ts    = tunnelGetState(f->node);
    twfRequire(service == tcpService(f) && lineGetWID(service) == lineGetWID(f->line) && state->client_line_ref_held &&
                   ts->owned_backends[0] == state && wire->phase == kVmessServerPhaseTcpConnecting &&
                   wire->crypto_ready,
               "TCP service was published without owner/worker/association state");
    twfRequire(lineGetRoutingContext(service)->local_listener_port == 8443 &&
                   lineGetSourceAddressContext(service)->port == 1357 &&
                   lineGetDestinationAddressContext(service)->port == wire->request.port &&
                   lineGetDestinationAddressContext(service)->proto_tcp &&
                   ! lineGetDestinationAddressContext(service)->proto_udp &&
                   lineGetAuthenticatedPassword(service) != NULL &&
                   lineGetUserAuthCount(service) == lineGetUserAuthCount(f->line),
               "TCP service lost authenticated ingress or selected destination context");
    const address_context_t *source         = lineGetSourceAddressContext(f->line);
    const address_context_t *service_source = lineGetSourceAddressContext(service);
    twfRequire(service_source->type_ip && service_source->domain != NULL && service_source->domain != source->domain &&
                   service_source->domain_len == source->domain_len &&
                   service_source->domain_resolved == source->domain_resolved &&
                   service_source->detected_protocols == source->detected_protocols &&
                   memoryEqual(&service_source->ip_address, &source->ip_address, sizeof(ip_addr_t)) &&
                   lineGetRoutingContext(service)->peer_source_port == 1357,
               "TCP service lost independent observed ingress metadata");
    twfRequireEqualText(service_source->domain, "peer.example", "TCP service changed the observed source name");
    const address_context_t *target = lineGetDestinationAddressContext(service);
    twfRequire(target->detected_protocols == 0 && ! addresscontextDestinationIsPinned(target) &&
                   ! addresscontextIsResolverDns(target),
               "TCP service leaked pre-auth wire destination metadata");
    if (wire->request.address_type == kVmessAtypDomain)
        twfRequire(! target->type_ip && target->domain != NULL && target->domain_len == wire->request.address_length &&
                       memoryEqual(target->domain, wire->request.address, target->domain_len),
                   "TCP service replaced the authenticated VMess target with wire metadata");
    const line_mark_t *wire_mark    = lineGetMark(f->line);
    const line_mark_t *service_mark = lineGetMark(service);
    twfRequire(wire_mark != NULL && service_mark != NULL && memoryEqual(wire_mark, service_mark, sizeof(*wire_mark)),
               "logical TCP request lost its routing mark");
    twfRequire(! linePrefersOrdinaryReadUpstream(service) && ! linePrefersOrdinaryReadDownstream(service),
               "service inherited unrelated wire read preferences");
    twfRequire(atomicLoadU64Relaxed(&ts->stats.applications) == 1 && atomicLoadU64Relaxed(&ts->stats.carriers) == 1 &&
                   atomicLoadU64Relaxed(&ts->stats.backends) == 0,
               "TCP lifetime split duplicated application/accounting counters");
}

static void tcpServiceContextAndSettlement(void)
{
    for (unsigned worker_stop = 0; worker_stop < 2; ++worker_stop)
    {
        est_fixture_t f;
        setup(&f, 1000);
        lineGetRoutingContext(f.line)->local_listener_port = 8443;
        lineGetRoutingContext(f.line)->peer_source_port    = 1357;
        address_context_t *source                          = lineGetSourceAddressContext(f.line);
        address_context_t *wire_target                     = lineGetDestinationAddressContext(f.line);
        twfRequire(addresscontextSetIpAddressPortProtocol(source, "192.0.2.10", 1357, IP_PROTO_TCP) &&
                       addresscontextSetIpAddressPortProtocol(wire_target, "203.0.113.20", 443, IP_PROTO_TCP) &&
                       addresscontextSetObservedDomain(source, (const uint8_t *) "peer.example", 12) &&
                       addresscontextSetObservedDomain(wire_target, (const uint8_t *) "cover.example", 13),
                   "TCP context fixture setup failed");
        source->detected_protocols |= kAddressContextProtocolTls;
        wire_target->detected_protocols |= kAddressContextProtocolTls;
        addresscontextSetDestinationPinned(wire_target, true);
        addresscontextSetResolverDns(wire_target, true);
        line_mark_t mark = {0};
        lineSetMark(f.line, &mark);
        linePreferOrdinaryReadBoth(f.line);
        f.on_init = verifyServiceInitContext;
        sendRequest(&f, false);
        line_t *service = tcpService(&f);
        lineRef(service);
        if (worker_stop)
        {
            quiesceServer(&f);
            drainServer(&f);
        }
        else
            tunnelCloseFrom(f.next, service);
        twfRequire(! lineIsAlive(service) && ! lineIsAlive(f.line),
                   "service close did not settle both exact lifetimes");
        twfRequireLineStateZeroed(service, f.node, "service close retained local state");
        twfRequireEqualU32(twfLineRefCount(service), 1, "service close retained a temporary reference");
        twfRequire(! f.up_finish_count && f.down_finish_count == ! worker_stop &&
                       ((vmessserver_tstate_t *) tunnelGetState(f.node))->owned_backends[0] == NULL,
                   "service close reflected or stranded an inventory obligation");
        if (worker_stop)
            twfRequire(! f.down_len && f.line->aborting, "worker stop forged an authenticated EOF");
        else
            verifyResponse(&f, (const uint8_t *) "", 0, true);
        lineUnref(service);
        closeFixture(&f);
    }
}

static vmess_body_ctx_t large_response_decoder;
static size_t           large_response_bytes;
static unsigned         large_response_frames;
static bool             large_response_ended;

enum
{
    kLargeResponseBytes = 32769
};

static input_result_t inspectLargeResponse(tunnel_t *t, line_t *wire, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    est_fixture_t *f = estContext(t);
    twfRequire(wire == f->line && lineIsAlive(wire), "encoded output used a dead or service line");
    size_t cursor = large_response_frames == 0 ? VMESS_RESPONSE_HEADER_SIZE : 0;
    if (cursor != 0)
        twfRequire(sbufGetLength(buf) >= cursor && memoryEqual(sbufGetRawPtr(buf), vector_response, cursor),
                   "large response changed its authenticated header");
    size_t   prefix = vmessBodyLengthSize(&large_response_decoder);
    uint32_t body   = 0;
    twfRequire(sbufGetLength(buf) >= cursor + prefix &&
                   vmessBodyLengthOpen(&large_response_decoder, sbufGetRawPtr(buf) + cursor, prefix, &body) ==
                       kWCryptoOk,
               "large response record length invalid");
    cursor += prefix;
    uint8_t plain[16384];
    size_t  length = 0;
    bool    eof    = false;
    twfRequire(
        sbufGetLength(buf) == cursor + body &&
            vmessBodyOpen(
                &large_response_decoder, sbufGetRawPtr(buf) + cursor, body, plain, sizeof(plain), &length, &eof) ==
                kWCryptoOk,
        "large response record failed authentication");
    for (size_t i = 0; i < length; ++i)
    {
        size_t ordinal = large_response_bytes + i;
        twfRequire(ordinal < kLargeResponseBytes + 4, "nested close emitted unadmitted response bytes");
        uint8_t expected =
            ordinal < kLargeResponseBytes ? (uint8_t) ordinal : (uint8_t) "TAIL"[ordinal - kLargeResponseBytes];
        twfRequire(plain[i] == expected, "nested close reordered/lost large response bytes");
    }
    large_response_bytes += length;
    twfRequire(! large_response_ended, "record followed authenticated EOF");
    large_response_ended = eof;
    ++large_response_frames;
    lineReuseBuffer(wire, buf);
    if (large_response_frames == 1)
    {
        tunnelHoldDownstreamInput(t, wire);
        line_t *service = tcpService(f);
        tunnelPrevDownstreamPayload(f->next, service, estBytes(service, "TAIL", 4));
        finishServiceDuringResponse(f);
        vmessserver_lstate_t *state = lineGetState(wire, f->node);
        twfRequire(bufferbudgetGetUsage(&state->response_budget).bytes == kLargeResponseBytes - length &&
                       lineRunnableEventCount(service) >= 2,
                   "wire did not retain its suffix ahead of the submitted reply and service close");
    }
    return kInputReady;
}

static void serviceFinishDuringPartialResponse(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, false);
    uint8_t key[16], iv[16];
    twfRequire(vmessResponseKeys(vector_key, vector_iv, key, iv) == kWCryptoOk &&
                   vmessBodyInit(&large_response_decoder,
                                 key,
                                 iv,
                                 VMESS_SECURITY_AES128_GCM,
                                 VMESS_OPTION_CHUNK | VMESS_OPTION_MASK | VMESS_OPTION_PADDING,
                                 kVmessCmdTcp,
                                 false,
                                 kVmessCounterWrap) == kWCryptoOk,
               "large-response independent decoder initialization failed");
    large_response_bytes = large_response_frames = 0;
    large_response_ended                         = false;
    f.prev->fnPayloadD                           = inspectLargeResponse;
    uint8_t input[kLargeResponseBytes];
    for (size_t i = 0; i < sizeof(input); ++i)
        input[i] = (uint8_t) i;
    line_t      *service  = tcpService(&f);
    sbuf_t      *response = estBytes(service, input, sizeof(input));
    const size_t charge   = sbufGetQueueCharge(response);
    tunnelPrevDownstreamPayload(f.next, service, response);
    vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
    twfRequire(! lineIsAlive(service) && lineIsAlive(f.line) && wire->tcp_service_line == NULL && wire->next_finished &&
                   tunnelNotifyPending(f.node, f.line, false, kNotifyGateOpen) &&
                   bufferqueueGetEntryCount(&wire->pending_down) == 2 &&
                   sbufGetQueueCharge(bufferqueueFront(&wire->pending_down)) == charge &&
                   bufferbudgetGetUsage(&wire->response_budget).bytes == sizeof(input) - VMESS_TCP_RECORD_SIZE + 4,
               "service retirement lost the queued suffix charge or its nested reply");
    twfRequire(tunnelFinishIsDeferred(f.node, f.line) && lineHasCloseDeadline(f.line) &&
                   ! lineRunnableEventCount(f.line),
               "service EOF lost the wire deadline behind a blocked response");
    tunnelReleaseDownstreamInput(f.prev, f.line);
    settle(&f);
    twfRequire(! lineIsAlive(service) && ! lineIsAlive(f.line) && large_response_ended &&
                   large_response_bytes == sizeof(input) + 4 && large_response_frames == 5 && f.up_finish_count == 0 &&
                   f.down_finish_count == 1,
               "service Finish lost response suffix, terminal record, or exact-line close ordering");
    twfRequireEqualU32(twfLineRefCount(service), 1, "partial response retained its dead service");
    checkServiceRetired(&f);
    vmessBodyDestroy(&large_response_decoder);
    closeFixture(&f);
}

static input_result_t acceptFirstResponse(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t        *frame = inputTake(input);
    est_fixture_t *f = estContext(prev);
    twfRequire(! f->down_len, "a canceled response suffix was delivered");
    f->down_len = sbufGetLength(frame);
    lineReuseBuffer(line, frame);
    tunnelHoldDownstreamInput(prev, line);
    return kInputReady;
}

static void runUploadDuringResponseRetry(bool strict)
{
    est_fixture_t f;
    setup(&f, 1000);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    ts->counter_policy       = strict ? kVmessCounterStrict : kVmessCounterWrap;
    sendRequest(&f, false);
    vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
    if (strict)
        wire->output_crypto.counter = UINT16_MAX - 1;
    f.prev->fnPayloadD                           = acceptFirstResponse;
    line_t *service                              = tcpService(&f);
    uint8_t input[2 * VMESS_TCP_RECORD_SIZE + 1] = {0};
    tunnelPrevDownstreamPayload(f.next, service, estBytes(service, input, sizeof(input)));
    twfRequire(f.down_len > VMESS_TCP_RECORD_SIZE && tunnelNotifyPending(f.node, f.line, false, kNotifyGateOpen),
               "response did not stop after the first record");

    // Model the upstream turn requested by a service capacity wake. A new
    // upload joins that turn just as the wire accepts one more response.
    f.down_len = 0;
    wloopEnterOperation();
    twfRequire(tunnelRequestTurn(f.node, f.line, true, false), "service could not request its upload turn");
    sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
    twfRequire(tunnelInputBytes(f.node, f.line, true) && ! f.up_len, "upload skipped the queued parser turn");
    tunnelReleaseDownstreamInput(f.prev, f.line);
    wloopLeaveOperation(f.env.loop);
    settle(&f);
    if (strict)
    {
        // The retry exhausted the response counter and retired the wire
        // before the parser could handle the other notification.
        twfRequire(! lineIsAlive(f.line) && ! f.up_len && f.down_len && f.down_finish_count == 1 &&
                       f.up_finish_count == 1 && atomic_load(&ts->stats.strict_exhaustion) == 1,
                   "terminal response retry did not cancel its simultaneous upload");
        twfRequireLineStateZeroed(f.line, f.node, "terminal response retry left wire state");
        closeFixture(&f);
        return;
    }
    twfRequire(f.down_len > VMESS_TCP_RECORD_SIZE && bufferbudgetGetUsage(&wire->response_budget).bytes == 1 &&
                   tunnelNotifyPending(f.node, f.line, false, kNotifyGateOpen) &&
                   ! tunnelInputBytes(f.node, f.line, true) && f.up_len == 11 && memoryEqual(f.up, "Hello VMess", 11),
               "a second response hold stranded a simultaneous upload");

    f.down_len         = 0;
    f.prev->fnPayloadD = estPayload;
    tunnelReleaseDownstreamInput(f.prev, f.line);
    settle(&f);
    twfRequire(f.down_len && ! bufferbudgetGetUsage(&wire->response_budget).charge && f.up_len == 11,
               "resuming the last record lost the response or repeated the upload");
    closeFixture(&f);
}

static void uploadDuringResponseRetry(void)
{
    runUploadDuringResponseRetry(false);
    runUploadDuringResponseRetry(true);
}

static void cancelWireResponse(void)
{
    for (unsigned stop = 0; stop < 2; ++stop)
    {
        est_fixture_t f;
        setup(&f, 1000);
        sendRequest(&f, false);
        f.prev->fnPayloadD = acceptFirstResponse;
        line_t *service    = tcpService(&f);
        lineRef(service);
        uint8_t input[VMESS_TCP_RECORD_SIZE + 1] = {0};
        tunnelPrevDownstreamPayload(f.next, service, estBytes(service, input, sizeof(input)));
        tunnelCloseFrom(f.next, service);
        twfReleaseObservedLine(service);
        vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
        twfRequire(tunnelFinishIsDeferred(f.node, f.line) && lineHasCloseDeadline(f.line) && wire->next_finished &&
                       tunnelNotifyPending(f.node, f.line, false, kNotifyGateOpen) &&
                       bufferbudgetGetUsage(&wire->response_budget).bytes == 1 && f.down_len > VMESS_TCP_RECORD_SIZE,
                   "wire lost the queued response after service retirement");
        if (stop)
        {
            wloopRequestQuiesce(f.env.loop);
            quiesceServer(&f);
            twfRequire(! tunnelNotifyPending(f.node, f.line, false, kNotifyGateOpen) && lineIsAlive(f.line) &&
                           bufferbudgetGetUsage(&wire->response_budget).bytes == 1,
                       "quiescence detached the response from its live wire");
            drainServer(&f);
        }
        else
        {
            tunnelCloseFrom(f.prev, f.line);
            settle(&f);
        }
        twfRequire(! lineIsAlive(f.line) && ! f.down_finish_count && ! f.up_finish_count,
                   "wire loss reflected delivery or retained a closing participant");
        twfRequireNoLeakedBuffers();
        closeFixture(&f);
    }
}

static void authenticationDeadlineAndCancellation(void)
{
    est_fixture_t f;
    twfSetTimeMS(twfRealTimeMS());
    setup(&f, 1000);
    sendBytes(&f, vector_request, sizeof(vector_request));
    twfExpireProxyInput(f.prev, f.node, f.line, true);
    for (unsigned turn = 0; turn < 4 && lineIsAlive(f.line); ++turn)
        discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.init_count && ! f.down_finish_count,
               "pending authentication started a service or retained an expired wire");
    twfRequireEqualU32(twfLineRefCount(f.line), 1, "expired wire retained its authentication job");
    closeFixture(&f);
    twfSetTimeMS(0);

    setup(&f, 10);
    twfRequireEqualU32(twfLineRefCount(f.line), 2, "pending wire must have only the creator and observer references");
    sendBytes(&f, vector_request, 15);
    const uint64_t end = getHRTimeUs() + 500000;
    while (lineIsAlive(f.line) && getHRTimeUs() < end)
        discard wloopProcessEvents(f.env.loop, 1);
    twfRequire(! lineIsAlive(f.line) && f.init_count == 0, "incomplete AuthID escaped handshake deadline");
    twfRequireEqualU32(twfLineRefCount(f.line), 1, "expired authentication retained its line");
    closeFixture(&f);

    setup(&f, 1000);
    sendBytes(&f, vector_request, 16);
    tunnelCloseFrom(f.prev, f.line);

    pump(&f, 10);
    twfRequire(f.init_count == 0 && f.down_finish_count == 0, "canceled auth reopened or reflected Finish");
    closeFixture(&f);
}

static void authenticationShutdown(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    /* The coordinator can close shared authentication admission while this
     * worker can still deliver a normal Payload and orderly Finish. */
    vmessserverAuthOnQuiesceRequest(f.node);
    sendBytes(&f, vector_request, sizeof(vector_request));
    twfRequire(! wloopIsQuiescing(f.env.loop) && ! lineIsAlive(f.line) && f.down_finish_count == 1 && ! f.init_count,
               "shared authentication stop did not reject the pending wire during an admitted turn");
    closeFixture(&f);

    setup(&f, 1000);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    sendBytes(&f, vector_request, sizeof(vector_request));
    uint64_t pending, bytes, cache;
    twfRequire(vmessserverAuthSnapshot(ts->auth, &pending, &bytes, &cache) && pending == 1 &&
                   bytes == sizeof(vector_request) && ! cache && ! f.init_count,
               "authentication did not queue the request before shutdown");
    quiesceServer(&f);
    twfRequire(! twfComponentTimers(f.env.loop), "authentication quiescence retained a timer");
    drainServer(&f);
    twfRequire(vmessserverAuthSnapshot(ts->auth, &pending, &bytes, &cache) && ! pending && ! bytes && ! cache &&
                   ! lineIsAlive(f.line) && ! f.down_finish_count && ! f.init_count,
               "worker drain ran the pending authentication job or retained its wire");
    closeFixture(&f);
}

static void authenticationRefreshWithBudget(size_t cache_bytes)
{
    est_fixture_t f;
    setup(&f, 1000);
    users_t users;
    twfRequire(usersCreate(&users), "managed snapshot table creation failed");
    user_t user;
    twfRequire(userCreate(&user, "ffffffff-ffff-ffff-ffff-ffffffffffff"), "initial UUID construction failed");
    userSetId(&user, 1);
    twfRequire(usersAddUser(&users, &user), "initial UUID insertion failed");
    userDestroy(&user);
    tunnel_t *auth = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), 0);
    twfRequire(auth != NULL, "managed authentication fixture allocation failed");
    authenticationclient_tstate_t *state = tunnelGetState(auth);
    mutexInit(&state->control_mutex);
    rwlockinit(&state->users_lock);
    state->users            = &users;
    state->users_generation = 1;
    state->started = state->users_loaded = state->clock_loaded            = true;
    state->sync_max_users                                                 = 100000;
    state->sync_max_bytes                                                 = 268435456;
    usersLookupByIdentifier(&users, 1)->runtime.identity_generation_floor = 1;
    vmessserver_tstate_t *ts                                              = tunnelGetState(f.node);
    ts->auth_cache_max_bytes                                              = cache_bytes;
    ts->auth_client_tunnel                                                = auth;
    ts->fallback_tunnel                                                   = f.next;
    refresh_trials                                                        = 0;
    refresh_auth                                                          = auth;
    sendRequest(&f, false);
    vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
    twfRequire(refresh_trials >= 3 && ls->phase != kVmessServerPhaseFallback && ls->user_handle.user_id == 42 &&
                   ls->user_handle.generation == 2,
               "a stale snapshot miss selected fallback instead of retrying the current users");
    twfRequireEqualU32(twfLineRefCount(f.line), 3, "authenticated line must retain owner, observation and service");
    twfRequire(tunnelNotifyPending(f.node, f.line, false, kNotifyPressure),
               "authenticated wire did not track service reply pressure");
    refresh_auth = NULL;
    closeFixture(&f);
    usersDestroy(&users);
    rwlockDestroy(&state->users_lock);
    mutexDestroy(&state->control_mutex);
    tunnelDestroy(auth);
}

static void authenticationRefreshAfterMiss(void)
{
    authenticationRefreshWithBudget(4U * 1024U * 1024U);
}

static void authenticationRefreshWithTightCache(void)
{
    /* Each vector fits separately, but old and replacement cannot coexist. The
     * miss releases its pinned old vector before replacement allocation. */
    authenticationRefreshWithBudget(192);
}

static void authenticationCacheRetry(void)
{
    est_fixture_t f;
    setup(&f, 5000);
    vmessserver_tstate_t *ts          = tunnelGetState(f.node);
    const size_t          cache_limit = ts->auth_cache_max_bytes;
    /* Simulate a full cache for the first build on this single worker. */
    ts->auth_cache_max_bytes = 1;
    sendBytes(&f, vector_request, sizeof(vector_request));
    const uint64_t end = getHRTimeUs() + 4000000;
    while (twfComponentTimers(f.env.loop) < 2 && lineIsAlive(f.line) && getHRTimeUs() < end)
        discard wloopProcessEvents(f.env.loop, 1);
    twfRequire(twfComponentTimers(f.env.loop) == 2 && f.init_count == 0,
               "missing cache retry alongside handshake deadline");
    /* The earlier timer must never fire before the rebuild is allowed, even
     * when the current clock happens to align with a maintenance timer. */
    const wtimer_t *retry = TIMER_ENTRY(f.env.loop->timers.root);
    twfRequire(retry->exact_deadline, "cache retry can fire before the rebuild deadline");

    ts->auth_cache_max_bytes = cache_limit;
    while (lineIsAlive(f.line) && f.init_count == 0 && getHRTimeUs() < end)
        discard wloopProcessEvents(f.env.loop, 10);
    twfRequire(f.init_count == 1 && f.down_finish_count == 0 && lineIsAlive(f.line),
               "cache recovery did not complete the waiting request without more traffic");
    discard tcpService(&f);
    closeFixture(&f);
}

static void fallbackSourceFinish(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    ts->fallback_tunnel      = f.next;
    ts->fallback_replay_config = (fallback_replay_config_t) {.delay_ms = 50};
    const uint8_t probe[] = "invalid-vmess-authentication-prefix-and-body";
    sendBytes(&f, probe, sizeof(probe) - 1);
    waitInitialized(&f);
    twfRequire(((vmessserver_lstate_t *) lineGetState(f.line, f.node))->phase == kVmessServerPhaseFallback,
               "unknown AuthID did not select fallback");
    tunnelCloseFrom(f.prev, f.line);

    twfRequire(f.up_len == sizeof(probe) - 1 && memoryCompare(f.up, probe, sizeof(probe) - 1) == 0,
               "source Finish lost delayed fallback prefix or body");
    twfRequire(f.up_finish_count == 1 && f.down_finish_count == 0, "fallback Finish direction changed");
    pump(&f, 60);
    closeFixture(&f);
}

static unsigned udp_deliveries;

static void verifyUdpIngress(est_fixture_t *f, line_t *backend)
{
    const routing_context_t *route = lineGetRoutingContext(backend);
    twfRequire(backend != f->line && route->local_listener_port == 8443 && route->peer_source_port == 53142 &&
                   route->src_ctx.port == 8443 && route->dest_ctx.proto_udp,
               "UDP backend Init lost the listener or peer port, or changed the selected transport");
}

static void setupUdpIngress(est_fixture_t *f)
{
    setup(f, 1000);
    routing_context_t *route   = lineGetRoutingContext(f->line);
    route->local_listener_port = 8443;
    route->peer_source_port    = 53142;
    twfRequire(addresscontextSetIpAddressPortProtocol(&route->src_ctx, "192.0.2.10", 8443, IP_PROTO_TCP),
               "UDP ingress fixture setup failed");
    f->on_init = verifyUdpIngress;
}

static void recordUdpDelivery(est_fixture_t *fixture, line_t *line)
{
    discard fixture;
    discard line;
    ++udp_deliveries;
}

static void udpBackendRecreation(void)
{
    est_fixture_t f;
    setupUdpIngress(&f);
    udp_deliveries = 0;
    f.on_up        = recordUdpDelivery;
    sendRequest(&f, true);
    sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
    vmessserver_lstate_t *ls      = lineGetState(f.line, f.node);
    line_t               *backend = ls->udp_remote_line;
    twfRequire(backend != NULL && f.up_len == 11, "UDP backend missing first datagram");
    lineRef(backend);
    tunnelCloseFrom(f.next, backend);
    twfRequire(! lineIsAlive(backend) && lineIsAlive(f.line), "UDP backend close killed wrong exact line");
    lineUnref(backend);
    sendBytes(&f, vector_frame_3_13_1, sizeof(vector_frame_3_13_1));
    twfRequire(f.init_count == 2 && f.up_len == 42, "UDP backend recreation lost next datagram");
    sendBytes(&f, vector_frame_3_13_2, sizeof(vector_frame_3_13_2));
    twfRequire(! lineIsAlive(f.line) && udp_deliveries == 2,
               "authenticated UDP termination was forwarded as an empty datagram");
    closeFixture(&f);
}

static void overflowResponses(est_fixture_t *f, line_t *line)
{
    f->on_est = NULL;
    sbuf_t *retained = twfTrackAcquired(sbufCreateWithPadding(8U * 1024U * 1024U, 64));
    sbufSetLength(retained, 1);
    sbufWrite(retained, "X", 1);
    discard line;
    tunnelPrevDownstreamPayload(f->next, tcpService(f), retained);
}

static void queuedResponseLimit(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, false);
    f.on_est = overflowResponses;
    tunnelPrevDownstreamEst(f.next, tcpService(&f));
    twfRequire(! lineIsAlive(f.line), "reentrant response queue exceeded its charge limit");
    twfRequire(f.line->aborting && ! f.up_finish_count && ! f.down_finish_count && ! f.down_len,
               "queue refusal published a successful terminal marker");
    const vmessserver_tstate_t *ts = tunnelGetState(f.node);
    twfRequire(atomicLoadU64Relaxed(&ts->stats.tx_application_bytes) == 0, "refused reply counted as admitted");
    closeFixture(&f);
}

static void sendCustomHeader(est_fixture_t *f, vmess_request_header_t request)
{
    memoryCopy(request.key, vector_key, 16);
    memoryCopy(request.iv, vector_iv, 16);
    vmess_prepared_key_t prepared;
    twfRequire(vmessPrepareKey(vector_uuid, &prepared) == kWCryptoOk, "custom key");
    uint8_t auth[16], random[4] = {1, 2, 3, 4}, nonce[8] = {0}, wire[512];
    size_t  length;
    twfRequire(vmessAuthIdCreate(&prepared, 1700000000, random, auth) == kWCryptoOk, "custom authid");
    twfRequire(vmessRequestHeaderSeal(prepared.cmd_key, auth, nonce, &request, NULL, 0, wire, sizeof(wire), &length) ==
                   kWCryptoOk,
               "custom header");
    sendBytes(f, wire, length);
    const uint64_t end = getHRTimeUs() + 1000000;
    while (lineIsAlive(f->line) &&
           ((vmessserver_lstate_t *) lineGetState(f->line, f->node))->phase == kVmessServerPhaseWaitInitial &&
           getHRTimeUs() < end)
        discard wloopProcessEvents(f->env.loop, 1);
}

static void customRequest(est_fixture_t *f, uint8_t security, uint8_t options, bool udp, bool packetaddr)
{
    vmess_request_header_t request = {.version        = 1,
                                      .command        = udp ? 2 : 1,
                                      .security       = security,
                                      .options        = options,
                                      .response       = 42,
                                      .address_type   = 1,
                                      .address_length = 4,
                                      .port           = 4242,
                                      .address        = {127, 0, 0, 1}};
    if (packetaddr)
    {
        static const char marker[] = "sp.packet-addr.v2fly.arpa";
        request.address_type       = 2;
        request.address_length     = sizeof(marker) - 1;
        request.port               = 0;
        memoryCopy(request.address, marker, sizeof(marker) - 1);
    }
    sendCustomHeader(f, request);
}

static void udpDomainRecreation(void)
{
    est_fixture_t f;
    setupUdpIngress(&f);
    vmess_request_header_t request = {
        .version        = 1,
        .command        = kVmessCmdUdp,
        .security       = VMESS_SECURITY_AES128_GCM,
        .options        = VMESS_OPTION_CHUNK | VMESS_OPTION_MASK | VMESS_OPTION_PADDING,
        .address_type   = kVmessAtypDomain,
        .address        = "backend.example",
        .address_length = sizeof("backend.example") - 1,
        .port           = 4242,
    };
    sendCustomHeader(&f, request);
    vmessserver_lstate_t *carrier = lineGetState(f.line, f.node);
    line_t               *remote  = carrier->udp_remote_line;
    twfRequire(remote != NULL, "native UDP domain did not initialize a backend");
    sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
    /* A connector can replace its destination after resolving the name. */
    twfRequire(addresscontextSetIpAddressPort(lineGetDestinationAddressContext(remote), "192.0.2.1", 4242),
               "mock UDP resolution failed");
    tunnelCloseFrom(f.next, remote);
    sendBytes(&f, vector_frame_3_13_1, sizeof(vector_frame_3_13_1));
    twfRequire(f.init_count == 2 && f.up_len == 42 && carrier->udp_remote_line != NULL,
               "recreated domain backend lost the next datagram");
    const address_context_t *destination = lineGetDestinationAddressContext(carrier->udp_remote_line);
    twfRequire(destination->port == 4242 && destination->domain != carrier->udp_target.domain,
               "recreated UDP destination shared carrier storage or changed its port");
    twfRequireEqualText(destination->domain, "backend.example", "recreated UDP backend lost the original domain");
    closeFixture(&f);
}

static tunnel_payload_result_t sealSend(est_fixture_t *f, vmess_body_ctx_t *sender, const void *bytes, size_t size)
{
    uint8_t wire[1024];
    size_t  length;
    twfRequire(vmessBodySeal(sender, bytes, size, false, wire, sizeof(wire), &length) == kWCryptoOk, "runtime seal");
    return tunnelSubmitPayload(f->prev, f->line, true, estBytes(f->line, wire, length), NULL, NULL);
}

static size_t decoded_batch_bytes;
static size_t decoded_batch_records;

static input_result_t verifyDecodedBatch(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (size_t i = 0; i < sbufGetLength(buf); ++i)
        twfRequire(bytes[i] == (uint8_t) (decoded_batch_bytes + i), "coalesced record plaintext changed order");
    decoded_batch_bytes += sbufGetLength(buf);
    ++decoded_batch_records;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void coalescedInputAtByteLimit(void)
{
    const uint8_t modes[]   = {VMESS_SECURITY_AES128_GCM, VMESS_SECURITY_CHACHA20_POLY1305};
    const uint8_t options[] = {VMESS_OPTION_CHUNK, VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH};
    for (size_t mode = 0; mode < ARRAY_SIZE(modes); ++mode)
        for (size_t option = 0; option < ARRAY_SIZE(options); ++option)
        {
            est_fixture_t f;
            setup(&f, 1000);
            customRequest(&f, modes[mode], options[option], false, false);
            twfRequire(lineIsAlive(f.line) && f.init_count == 1, "batch request rejected");
            tunnelPrevDownstreamEst(f.next, tcpService(&f));
            f.next->fnPayloadU    = verifyDecodedBatch;
            decoded_batch_bytes   = 0;
            decoded_batch_records = 0;
            vmess_body_ctx_t tx   = {0};
            twfRequire(
                vmessBodyInit(
                    &tx, vector_key, vector_iv, modes[mode], options[option], kVmessCmdTcp, true, kVmessCounterWrap) ==
                    kWCryptoOk,
                "batch sender initialization failed");
            uint8_t     *wire = memoryAllocate(kVmessServerMaxPendingBytes);
            uint8_t      plain[32768];
            size_t       wire_bytes = 0, plain_bytes = 0, records = 0;
            const size_t overhead = vmessBodyLengthSize(&tx) + 16;
            while (wire_bytes < kVmessServerMaxPendingBytes)
            {
                size_t remaining = kVmessServerMaxPendingBytes - wire_bytes;
                twfRequire(remaining > overhead, "batch fixture left an incomplete record");
                size_t length = min(sizeof(plain), remaining - overhead);
                for (size_t i = 0; i < length; ++i)
                    plain[i] = (uint8_t) (plain_bytes + i);
                size_t written = 0;
                twfRequire(vmessBodySeal(&tx, plain, length, false, wire + wire_bytes, remaining, &written) ==
                                   kWCryptoOk &&
                               written == length + overhead,
                           "batch record sealing failed");
                wire_bytes += written;
                plain_bytes += length;
                ++records;
            }
            /* The source already owns every body byte. Reserving an announced
             * body length again would reject this otherwise admissible batch. */
            sendBytes(&f, wire, wire_bytes);
            memoryFree(wire);
            settle(&f);
            twfRequire(lineIsAlive(f.line) && decoded_batch_bytes == plain_bytes && decoded_batch_records == records,
                       "valid full-budget batch was refused or not drained incrementally");
            vmessserver_tstate_t *ts   = tunnelGetState(f.node);
            buffer_budget_cost_t  used = lineInputCost(f.line, true);
            twfRequire(used.bytes == 0 && used.charge == 0 && tunnelInputBytes(f.node, f.line, true) == 0 &&
                           atomic_load(&ts->stats.rx_records) == records &&
                           atomic_load(&ts->stats.rx_application_bytes) == plain_bytes &&
                           atomic_load(&ts->stats.reasons[kVmessServerReasonAdmission]) == 0,
                       "batch left reservations or incorrect receive statistics");
            for (size_t i = 0; i < 17; ++i)
                plain[i] = (uint8_t) (plain_bytes + i);
            sealSend(&f, &tx, plain, 17);
            twfRequire(lineIsAlive(f.line) && decoded_batch_bytes == plain_bytes + 17 &&
                           decoded_batch_records == records + 1,
                       "batch drain lost the next record or advanced its nonce twice");
            vmessBodyDestroy(&tx);
            closeFixture(&f);
        }
}

static void partialInputAccounting(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    customRequest(&f, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH, false, false);
    twfRequire(lineIsAlive(f.line) && f.init_count == 1, "partial-input request rejected");
    vmess_body_ctx_t tx = {0};
    twfRequire(vmessBodyInit(&tx,
                             vector_key,
                             vector_iv,
                             VMESS_SECURITY_AES128_GCM,
                             VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH,
                             kVmessCmdTcp,
                             true,
                             kVmessCounterWrap) == kWCryptoOk,
               "partial-input sender initialization failed");
    uint8_t plain[256], wire[512];
    memorySet(plain, 'P', sizeof(plain));
    size_t length = 0;
    twfRequire(vmessBodySeal(&tx, plain, sizeof(plain), false, wire, sizeof(wire), &length) == kWCryptoOk,
               "partial-input sealing failed");
    const size_t prefix = vmessBodyLengthSize(&tx);
    sendBytes(&f, wire, prefix);
    twfRequire(lineIsAlive(f.line) && f.up_len == 0, "length-only input was delivered or refused");
    vmessserver_lstate_t *ls   = lineGetState(f.line, f.node);
    buffer_budget_cost_t  used = lineInputCost(f.line, true);
    twfRequire(used.bytes == 0 && ! used.charge && ls->input_crypto.pending &&
                   ls->input_crypto.pending_wire_length == length - prefix,
               "announced body charged missing bytes or lost the validated length");
    sendBytes(&f, wire + prefix, 7);
    twfRequire(lineIsAlive(f.line) && f.up_len == 0, "partial body was delivered or refused");
    used = lineInputCost(f.line, true);
    twfRequire(used.bytes == 7 && used.charge > 7 && ls->input_crypto.pending,
               "partial body did not charge exactly its received bytes");
    sendBytes(&f, wire + prefix + 7, length - prefix - 7);
    twfRequire(lineIsAlive(f.line) && f.up_len == sizeof(plain) && memoryCompare(f.up, plain, sizeof(plain)) == 0,
               "fragmented body plaintext was lost");
    used = lineInputCost(f.line, true);
    twfRequire(used.bytes == 0 && used.charge == 0, "completed body retained its reservation");
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void recordTailAtCapacity(void)
{
    enum
    {
        kBodyAtFinish,
        kEofAtFinish,
        kEofOnRetry
    };
    for (unsigned mode = kBodyAtFinish; mode <= kEofOnRetry; ++mode)
    {
        const bool    eof      = mode != kBodyAtFinish;
        const uint8_t security = eof ? VMESS_SECURITY_NONE : VMESS_SECURITY_AES128_GCM;
        const uint8_t options  = VMESS_OPTION_CHUNK | VMESS_OPTION_MASK;
        est_fixture_t f;
        setup(&f, 1000);
        customRequest(&f, security, options, false, false);
        line_t *service = tcpService(&f);
        tunnelHoldUpstreamInput(f.next, service);
        vmess_body_ctx_t tx = {0};
        twfRequire(
            vmessBodyInit(&tx, vector_key, vector_iv, security, options, kVmessCmdTcp, true, kVmessCounterWrap) ==
                kWCryptoOk,
            "record tail sender setup failed");
        uint8_t wire[(kVmessServerBurst + 1) * 32];
        size_t  used = 0;
        for (unsigned i = 0; i <= kVmessServerBurst; ++i)
        {
            const uint8_t value = i;
            const bool    final = eof && i == kVmessServerBurst;
            size_t        written;
            twfRequire(
                vmessBodySeal(&tx, final ? NULL : &value, ! final, final, wire + used, sizeof(wire) - used, &written) ==
                    kWCryptoOk,
                "record tail seal failed");
            used += written;
        }
        sendBytes(&f, wire, used - 1);
        const vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
        twfRequire(lineQueuedPayloadCount(service, true) == kVmessServerBurst &&
                       ! tunnelInputAwaitingResume(f.node, f.line, true) && ! ls->waiting_for_remote &&
                       ls->input_crypto.pending == ! eof && tunnelInputBytes(f.node, f.line, true) == (eof ? 1U : 16U),
                   "partial record waited for service capacity at a spent turn");
        sendBytes(&f, wire + used - 1, 1);
        settle(&f);
        twfRequire(tunnelInputAwaitingResume(f.node, f.line, true) && ls->waiting_for_remote == service &&
                       ls->input_crypto.pending && tunnelInputBytes(f.node, f.line, true) == (eof ? 0U : 17U) &&
                       ! f.up_len,
                   "complete record did not wait for service capacity");
        if (mode != kEofOnRetry)
        {
            tunnelCloseFrom(f.prev, f.line);
            twfRequire(tunnelFinishIsDeferred(f.node, f.line), "wire Finish skipped prepared record");
        }
        tunnelReleaseUpstreamInput(f.next, service);
        settle(&f);
        const vmessserver_tstate_t *ts = tunnelGetState(f.node);
        twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && f.up_len == kVmessServerBurst + (eof ? 0U : 1U) &&
                       f.up_finish_count == 1 && ! lineInputCost(f.line, true).charge &&
                       atomicLoadU64Relaxed(&ts->stats.rx_records) == kVmessServerBurst + 1,
                   "wire drain lost the prepared record or misread a zero-body EOF");
        for (size_t i = 0; i < f.up_len; ++i)
            twfRequire(f.up[i] == i, "wire Finish changed the decoded order");
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

/* Model a timed stream writer. Its first delivery is complete, but the
 * retained bytes still count against the service's producer watermarks. */
static input_result_t holdServiceUpload(tunnel_t *self, line_t *service, input_t *input)
{
    twfRequire(inputLength(input) == 11, "unexpected initial service record");
    tunnelSetInputDrainable(self, service, true, true);
    return kInputReady;
}

static void releaseServiceUpload(void *userdata)
{
    est_fixture_t *f       = userdata;
    line_t        *service = tcpService(f);
    sbuf_t        *buf     = inputTake(tunnelInput(f->next, service, true));
    twfRequire(! f->up_len && sbufGetLength(buf) == 11 && memoryEqual(sbufGetRawPtr(buf), "Hello VMess", 11),
               "retained upload changed or a later record overtook it");
    lineReuseBuffer(service, buf);
    tunnelSetInputDrainable(f->next, service, true, false);
}

static void finishAtRetainedCapacity(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, false);
    line_t *service = tcpService(&f);
    lineRef(service);
    tunnel_drain_t wake = {0};
    twfRequire(tunnelRetainDrain(f.next, service, &wake), "service could not arm its writer");
    f.next->fnPayloadU = holdServiceUpload;
    sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
    settle(&f);
    f.next->fnPayloadU  = estPayload;
    const size_t charge = lineDrainableCost(service, true).charge;
    twfRequire(charge && lineTryRebindBudget(f.next, service, true, NULL, charge + charge / 2),
               "could not place retained input above high water");
    sendBytes(&f, vector_frame_3_13_1, sizeof(vector_frame_3_13_1));
    settle(&f);
    twfRequire(! tunnelDeliveryPending(service, true) && tunnelNotifyPending(f.node, service, true, kNotifyCapacity),
               "complete record did not wait for retained service input");
    tunnelCloseFrom(f.prev, f.line);
    settle(&f);
    twfRequire(tunnelFinishIsDeferred(f.node, f.line) && tunnelInputBytes(f.node, f.line, true) &&
                   tunnelNotifyPending(f.node, service, true, kNotifyCapacity) && ! f.up_finish_count,
               "wire Finish abandoned the capacity wait");
    twfRequire(tunnelRunDrain(&wake, releaseServiceUpload, &f), "wire Finish canceled the service writer");
    settle(&f);
    twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && ! lineIsAlive(service) && ! service->aborting &&
                   f.up_len == 31 && f.up_finish_count == 1 && ! lineInputCost(f.line, true).charge &&
                   ! lineInputCost(service, true).charge,
               "low water failed to deliver the final upload and close both lines");
    for (size_t i = 0; i < f.up_len; ++i)
        twfRequire(f.up[i] == i, "wire Finish changed the final record");
    twfReleaseObservedLine(service);
    closeFixture(&f);
}

static void inputAdmissionLimits(void)
{
    for (unsigned excess = 0; excess <= 1; ++excess)
    {
        est_fixture_t f;
        setup(&f, 1000);
        const size_t length = 65536U + excess;
        uint8_t     *wire   = memoryAllocateZero(length);
        memoryCopy(wire, vector_request, sizeof(vector_request));
        sendBytes(&f, wire, length);
        memoryFree(wire);
        twfRequire(lineIsAlive(f.line) == (excess == 0), "unauthenticated input did not enforce its 64KiB boundary");
        if (excess != 0)
        {
            vmessserver_tstate_t *ts = tunnelGetState(f.node);
            twfRequire(f.init_count == 0 && atomic_load(&ts->stats.reasons[kVmessServerReasonAdmission]) == 1,
                       "unauthenticated overflow reached the protected target or had the wrong reason");
        }
        closeFixture(&f);
    }
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, false);
    sbuf_t *oversized = twfTrackAcquired(sbufCreateWithPadding(8U * 1024U * 1024U, 64));
    sbufSetLength(oversized, 1);
    sbufWrite(oversized, "X", 1);
    tunnelNextUpstreamPayload(f.prev, f.line, oversized);
    twfRequire(lineIsAlive(f.line) && tunnelInputBytes(f.node, f.line, true) == 1 &&
                   lineInputCost(f.line, true).charge < kLinePayloadLimit && ! f.up_len,
               "a tiny partial record retained oversized backing");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.up_finish_count,
               "partial length signaled a successful end");
    closeFixture(&f);

    setup(&f, 1000);
    sendRequest(&f, false);
    vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
    sendBytes(&f, vector_frame_3_13_0, vmessBodyLengthSize(&wire->input_crypto));
    twfRequire(wire->input_crypto.pending && ! tunnelInputHasItem(f.node, f.line, true),
               "length-only record lost its pending body");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.up_len && ! f.up_finish_count,
               "missing final TCP body became an orderly Finish");
    closeFixture(&f);

    setup(&f, 1000);
    sendRequest(&f, false);
    sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0) - 1);
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.up_len && ! f.up_finish_count,
               "partial final TCP record became an orderly Finish");
    closeFixture(&f);
}

static void serverCounterWrap(void)
{
    const uint8_t modes[] = {VMESS_SECURITY_AES128_GCM, VMESS_SECURITY_CHACHA20_POLY1305};
    for (size_t m = 0; m < 2; ++m)
        for (unsigned udp = 0; udp < 2; ++udp)
        {
            est_fixture_t f;
            setup(&f, 1000);
            customRequest(&f, modes[m], 29, udp, false);
            twfRequire(lineIsAlive(f.line) && f.init_count == 1, "wrap request rejected");
            vmess_body_ctx_t tx = {0}, rx = {0};
            uint8_t          key[16], iv[16];
            twfRequire(vmessResponseKeys(vector_key, vector_iv, key, iv) == kWCryptoOk, "wrap keys");
            twfRequire(vmessBodyInit(&tx, vector_key, vector_iv, modes[m], 29, udp ? 2 : 1, true, kVmessCounterWrap) ==
                               kWCryptoOk &&
                           vmessBodyInit(&rx, key, iv, modes[m], 29, udp ? 2 : 1, false, kVmessCounterWrap) ==
                               kWCryptoOk &&
                           vmessBodySetLengthMaterial(&rx, vector_key, vector_iv) == kWCryptoOk,
                       "wrap contexts");
            for (uint32_t i = 0; i < 131074; ++i)
            {
                uint8_t data = (uint8_t) i;
                f.up_len = f.down_len = 0;
                sealSend(&f, &tx, &data, 1);
                twfRequire(lineIsAlive(f.line) && f.up_len == 1 && f.up[0] == data,
                           "server RX closed early or changed record at wrap");
                vmessserver_lstate_t *ls      = lineGetState(f.line, f.node);
                line_t               *backend = udp ? ls->udp_remote_line : ls->tcp_service_line;
                tunnelPrevDownstreamPayload(f.next, backend, estBytes(backend, &data, 1));
                twfRequire(lineIsAlive(f.line), "server TX closed at wrap");
                size_t   prefix = i == 0 ? VMESS_RESPONSE_HEADER_SIZE : 0;
                uint32_t body;
                twfRequire(vmessBodyLengthOpen(&rx, f.down + prefix, vmessBodyLengthSize(&rx), &body) == kWCryptoOk,
                           "response length discontinuity");
                prefix += vmessBodyLengthSize(&rx);
                uint8_t actual[128];
                size_t  count;
                bool    eof;
                twfRequire(f.down_len == prefix + body &&
                               vmessBodyOpen(&rx, f.down + prefix, body, actual, sizeof(actual), &count, &eof) ==
                                   kWCryptoOk &&
                               count == 1 && actual[0] == data && ! eof,
                           "response body discontinuity");
            }
            vmessserver_tstate_t *ts = tunnelGetState(f.node);
            twfRequire(atomic_load(&ts->stats.wrap_events) == 4, "wrap events not published independently");
            vmessBodyDestroy(&tx);
            vmessBodyDestroy(&rx);
            closeFixture(&f);
        }
}

static void deniedSecurityAndTermination(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    ts->allowed_security     = 1U << kVmessServerModeNone;
    customRequest(&f, VMESS_SECURITY_AES128_GCM, 13, false, false);
    twfRequire(! lineIsAlive(f.line) && f.init_count == 0 &&
                   atomic_load(&ts->stats.reasons[kVmessServerReasonSecurityDenied]) == 1,
               "denied authenticated security reached protected Init");
    closeFixture(&f);
    for (unsigned termination = 0; termination < 2; ++termination)
    {
        setup(&f, 1000);
        ts                   = tunnelGetState(f.node);
        ts->send_termination = termination;
        sendRequest(&f, false);
        tunnelPrevDownstreamPayload(f.next, tcpService(&f), estBytes(f.line, "A", 1));
        size_t size = f.down_len;
        tunnelCloseFrom(f.next, tcpService(&f));
        twfRequire(! lineIsAlive(f.line) && (f.down_len > size) == (bool) termination,
                   "server termination selection ignored");
        closeFixture(&f);
    }
    setup(&f, 1000);
    ts                 = tunnelGetState(f.node);
    ts->counter_policy = kVmessCounterStrict;
    sendRequest(&f, false);
    vmessserver_lstate_t *ls  = lineGetState(f.line, f.node);
    ls->output_crypto.counter = 65534;
    tunnelPrevDownstreamPayload(f.next, tcpService(&f), estBytes(f.line, "A", 1));
    twfRequire(lineIsAlive(f.line) && ls->output_crypto.counter == 65535, "strict final data lost");
    tunnelPrevDownstreamPayload(f.next, tcpService(&f), estBytes(f.line, "B", 1));
    twfRequire(! lineIsAlive(f.line) && atomic_load(&ts->stats.strict_exhaustion) == 1,
               "server strict output reused nonce");
    closeFixture(&f);
}

static tunnel_payload_result_t sendPacket(est_fixture_t *f, vmess_body_ctx_t *tx, unsigned destination, bool ipv6,
                                          bool empty)
{
    vmess_packet_addr_t address    = {.address_type = ipv6 ? 3 : 1, .port = (uint16_t) (4242 + destination)};
    address.address[ipv6 ? 15 : 3] = (uint8_t) (destination + 1);
    if (! ipv6)
        address.address[0] = 127;
    uint8_t data[32];
    size_t  prefix;
    twfRequire(vmessPacketAddrEncode(&address, data, sizeof(data), &prefix) == kWCryptoOk, "packet envelope");
    data[prefix] = (uint8_t) destination;
    return sealSend(f, tx, data, prefix + ! empty);
}

static size_t burst_count, burst_seen[2];
static bool   replace_burst_backend;
static input_result_t checkBurstRecord(tunnel_t *sink, line_t *service, input_t *input)
{
    sbuf_t        *buf   = inputTake(input);
    est_fixture_t *f = estContext(sink);
    unsigned       index = lineGetDestinationAddressContext(service)->port - 4242U;
    twfRequire(index < ARRAY_SIZE(burst_seen) && sbufGetLength(buf) == 1 &&
                   *sbufGetRawPtr(buf) == (uint8_t) burst_seen[index],
               "decoded burst changed record order or destination");
    ++burst_seen[index];
    if (burst_count++ == 0)
        tunnelHoldPressure(f->next, service, true);
    lineReuseBuffer(service, buf);
    if (replace_burst_backend && burst_count == kVmessServerBurst + 1U)
        tunnelCloseFrom(sink, service);
    return kInputReady;
}

enum
{
    kBurstRecords = 4097
};

/* Several upstream calls share an outer frame. Ending a carrier
 * buffer exactly at the record quantum still leaves earlier work on
 * the destination. */
static input_result_t submitSplitBatch(tunnel_t *owner, line_t *line, input_t *incoming)
{
    sbuf_t      *input = inputTake(incoming);
    const size_t count = sbufGetLength(input) / kBurstRecords;
    const size_t chunk = count * kVmessServerBurst;
    while (sbufGetLength(input) > chunk)
    {
        sbuf_t *part = estBytes(line, sbufGetRawPtr(input), chunk);
        sbufShiftRight(input, chunk);
        tunnelNextUpstreamPayload(owner, line, part);
    }
    tunnelNextUpstreamPayload(owner, line, input);
    return kInputReady;
}

static void recordBurstAcrossTurns(void)
{
    enum
    {
        kCapacity = kBurstRecords * 32
    };
    for (unsigned role = 0; role < 10; ++role)
    {
        const bool abort_service = role == 8;
        const bool finish        = role >= 7;
        const bool udp           = role != 0 && ! finish;
        const bool mixed         = role == 6;
        const bool packetaddr    = role == 2 || role == 3 || role == 5 || mixed;
        replace_burst_backend    = role == 4 || role == 5;
        burst_seen[0] = burst_seen[1] = 0;
        size_t        expected[2]     = {0};
        est_fixture_t f;
        setup(&f, 1000);
        customRequest(&f, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK, udp, packetaddr);
        f.next->fnPayloadU  = checkBurstRecord;
        burst_count         = 0;
        vmess_body_ctx_t tx = {0};
        twfRequire(vmessBodyInit(&tx,
                                 vector_key,
                                 vector_iv,
                                 VMESS_SECURITY_AES128_GCM,
                                 VMESS_OPTION_CHUNK,
                                 udp ? kVmessCmdUdp : kVmessCmdTcp,
                                 true,
                                 kVmessCounterWrap) == kWCryptoOk,
                   "burst sender setup");
        uint8_t plain[8];
        size_t   prefix = 0;
        uint8_t *input = memoryAllocate(kCapacity);
        size_t   size  = 0;
        for (unsigned i = 0; i < kBurstRecords; ++i)
        {
            unsigned index = mixed && i % 4 == 1;
            if (packetaddr)
            {
                const vmess_packet_addr_t addr = {.address_type = kVmessAtypIpv4,
                                                  .address      = {127, 0, 0, (uint8_t) (index + 1)},
                                                  .port         = (uint16_t) (4242 + index)};
                twfRequire(vmessPacketAddrEncode(&addr, plain, sizeof(plain), &prefix) == kWCryptoOk && prefix == 7,
                           "burst destination setup");
            }
            plain[prefix]  = (uint8_t) expected[index]++;
            size_t written = 0;
            twfRequire(vmessBodySeal(&tx, plain, prefix + 1, false, input + size, kCapacity - size, &written) ==
                           kWCryptoOk,
                       "failed to append a burst record");
            size += written;
        }
        if (finish)
            tunnelHoldUpstreamInput(f.next, tcpService(&f));
        if (role == 3)
        {
            f.prev->fnPayloadU = submitSplitBatch;
            tunnelUpstreamPayload(f.prev, f.line, estBytes(f.line, input, size));
        }
        else
            sendBytes(&f, input, size);
        memoryFree(input);
        twfRequire(lineCanStartWork(f.line, f.node) && tunnelInputAwaitingResume(f.node, f.line, true) &&
                       burst_count <= kVmessServerBurst && tunnelInputBytes(f.node, f.line, true) > 0 &&
                       lineInputCost(f.line, true).charge > 0,
                   "first burst missed its yield or lost the reserved wire suffix");
        /* Finish can reach the delivered suffix immediately, but it
         * cannot overtake a later submission already parked behind it. */
        const bool extra = ! finish || role == 9;
        if (extra)
        {
            plain[prefix] = (uint8_t) expected[0]++;
            sealSend(&f, &tx, plain, prefix + 1);
        }
        if (finish)
        {
            line_t *service = tcpService(&f);
            lineRef(service);
            tunnelCloseFrom(f.prev, f.line);
            settle(&f);
            twfRequire(tunnelFinishIsDeferred(f.node, f.line) == ! extra && lineHasCloseDeadline(f.line) &&
                           lineQueuedPayloadCount(f.line, true) == extra &&
                           tunnelReceiverPayloadPending(f.next, service, true) && ! burst_count &&
                           ! f.up_finish_count && ! lineRunnableEventCount(f.line),
                       "wire Finish abandoned the charged input suffix or spun through a blocked handoff");
            if (abort_service)
                tunnelFailLine(f.next, service);
            else
                tunnelReleaseUpstreamInput(f.next, service);
            settle(&f);
            twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(service) && f.line->aborting == abort_service &&
                           service->aborting == abort_service && ! f.down_finish_count,
                       "wire and service did not retire together after the blocked handoff");
            if (abort_service)
                twfRequire(! burst_count && ! f.up_finish_count, "service Abort delivered input or a graceful Finish");
            else
                twfRequire(burst_count == (size_t) kBurstRecords + extra && f.up_finish_count == 1,
                           "service Finish overtook retained TCP input or marker count changed");
            twfReleaseObservedLine(service);
            vmessBodyDestroy(&tx);
            closeFixture(&f);
            continue;
        }
        settle(&f);
        twfRequire(burst_count == kBurstRecords + 1 && lineCanStartWork(f.line, f.node) &&
                       f.init_count == (replace_burst_backend || mixed ? 2U : 1U) &&
                       tunnelInputBytes(f.node, f.line, true) == 0 && burst_seen[0] == expected[0] &&
                       burst_seen[1] == expected[1] && ! lineInputCost(f.line, true).charge,
                   "delayed records lost their turn, retained bytes or selected the wrong backend");
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

static void verifyPacketReplies(est_fixture_t *f, bool ipv6, const unsigned *destinations, const char *const *payloads,
                                size_t count)
{
    twfRequire(f->down_len >= VMESS_RESPONSE_HEADER_SIZE, "packetaddr response header missing");
    uint16_t length = 0;
    twfRequire(vmessResponseLengthOpen(vector_response_key, vector_response_iv, f->down, &length) == kWCryptoOk &&
                   length == 4 &&
                   vmessResponseHeaderOpen(vector_response_key, vector_response_iv, 42, f->down + 18, 20) == kWCryptoOk,
               "packetaddr response header authentication failed");
    vmess_body_ctx_t rx = {0};
    twfRequire(vmessBodyInit(&rx, vector_response_key, vector_response_iv, 3, 13, 2, false, kVmessCounterWrap) ==
                   kWCryptoOk,
               "packetaddr reply decoder initialization failed");
    size_t cursor = VMESS_RESPONSE_HEADER_SIZE;
    for (size_t index = 0; index < count; ++index)
    {
        uint32_t body_length = 0;
        size_t   prefix      = vmessBodyLengthSize(&rx);
        twfRequire(cursor <= f->down_len && prefix <= f->down_len - cursor &&
                       vmessBodyLengthOpen(&rx, f->down + cursor, prefix, &body_length) == kWCryptoOk,
                   "packetaddr reply length invalid");
        cursor += prefix;
        uint8_t plain[128];
        size_t  plain_length = 0;
        bool    eof          = false;
        twfRequire(body_length <= f->down_len - cursor &&
                       vmessBodyOpen(&rx, f->down + cursor, body_length, plain, sizeof(plain), &plain_length, &eof) ==
                           kWCryptoOk &&
                       ! eof,
                   "packetaddr reply body invalid");
        cursor += body_length;
        vmess_packet_addr_t address;
        size_t              envelope = 0;
        twfRequire(vmessPacketAddrDecode(plain, plain_length, &address, &envelope) == kWCryptoOk &&
                       address.address_type == (ipv6 ? 3 : 1) && address.port == 4242 + destinations[index],
                   "packetaddr reply lost immutable family/port");
        uint8_t expected_ip[16]    = {0};
        expected_ip[ipv6 ? 15 : 3] = (uint8_t) (destinations[index] + 1);
        if (! ipv6)
            expected_ip[0] = 127;
        twfRequire(memoryEqual(address.address, expected_ip, ipv6 ? 16 : 4), "packetaddr reply lost immutable IP");
        size_t payload_length = strlen(payloads[index]);
        twfRequire(plain_length == envelope + payload_length &&
                       memoryEqual(plain + envelope, payloads[index], payload_length),
                   "packetaddr reply changed datagram bytes/boundary");
    }
    twfRequire(cursor == f->down_len, "packetaddr reply stream has unexpected records");
    vmessBodyDestroy(&rx);
}

static void packetaddrDeniedBeforeTable(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    ts->packetaddr           = false;
    customRequest(&f, VMESS_SECURITY_AES128_GCM, 13, true, true);
    twfRequire(! lineIsAlive(f.line) && f.init_count == 0 && f.est_count == 0 &&
                   atomicLoadU64Relaxed(&ts->stats.reasons[kVmessServerReasonCommandDenied]) == 1 &&
                   ts->owned_backends[0] == NULL,
               "denied packetaddr request did not settle before table/backend creation");
    closeFixture(&f);
}

static void packetaddrReplayBeforeTable(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    vmess_prepared_key_t  key;
    uint8_t               auth[16], random[4] = {1, 2, 3, 4};
    twfRequire(
        vmessPrepareKey(vector_uuid, &key) == kWCryptoOk &&
            vmessAuthIdCreate(&key, 1700000000, random, auth) == kWCryptoOk &&
            vmessReplayAdmit(
                ts->replay, auth, vector_uuid, vector_key, vector_iv, 1700000000, 1700000000, getHRTimeUs() / 1000U),
        "packetaddr replay refusal setup failed");
    memorySecureZero(&key, sizeof(key));
    customRequest(&f, VMESS_SECURITY_AES128_GCM, 13, true, true);
    twfRequire(! lineIsAlive(f.line) && f.init_count == 0 && f.est_count == 0 &&
                   atomicLoadU64Relaxed(&ts->stats.reasons[kVmessServerReasonReplayOrCapacity]) == 1 &&
                   ts->owned_backends[0] == NULL,
               "replayed packetaddr request did not settle before table/backend creation");
    closeFixture(&f);
}

static void packetaddrBackends(void)
{
    for (unsigned ipv6 = 0; ipv6 < 2; ++ipv6)
    {
        est_fixture_t f;
        setupUdpIngress(&f);
        customRequest(&f, VMESS_SECURITY_AES128_GCM, 13, true, true);
        twfRequire(f.init_count == 0 && f.est_count == 1, "magic target leaked to backend");
        vmess_body_ctx_t tx = {0};
        twfRequire(
            vmessBodyInit(&tx, vector_key, vector_iv, VMESS_SECURITY_AES128_GCM, 13, 2, true, kVmessCounterWrap) ==
                kWCryptoOk,
            "packet sender");
        sendPacket(&f, &tx, 0, ipv6, true);
        sendPacket(&f, &tx, 1, ipv6, false);
        vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
        twfRequire(ls->udp_destination_count == 2 && f.init_count == 2 && f.up_len == 1,
                   "packetaddr lost empty datagram or destination separation");
        line_t *a = ls->udp_destinations[0], *b = ls->udp_destinations[1];
        twfRequire(lineGetAuthenticatedPassword(a) != NULL, "packetaddr lost authenticated identity");
        sendPacket(&f, &tx, 2, ipv6, false);
        vmessserver_tstate_t *ts = tunnelGetState(f.node);
        twfRequire(f.init_count == 2 && lineIsAlive(f.line) &&
                       atomic_load(&ts->stats.reasons[kVmessServerReasonDestinationCapacity]) == 1,
                   "packetaddr destination capacity closed established destinations");
        /* Replies borrow immutable backend targets even after a connector has
         * replaced its destination context. They queue independent owned bytes. */
        addresscontextSetPort(lineGetDestinationAddressContext(b), 9999);
        tunnelPrevDownstreamPayload(f.next, b, estBytes(b, "B", 1));
        tunnelPrevDownstreamPayload(f.next, a, estBytes(a, "", 0));
        twfRequire(f.down_len > VMESS_RESPONSE_HEADER_SIZE, "packetaddr reply/empty datagram absent");
        const unsigned    destinations[] = {1, 0};
        const char *const payloads[]     = {"B", ""};
        verifyPacketReplies(&f, ipv6, destinations, payloads, ARRAY_SIZE(destinations));
        twfRequire(atomic_load(&ts->stats.rx_application_bytes) == 1 &&
                       atomic_load(&ts->stats.tx_application_bytes) == 1,
                   "packetaddr counted envelopes as application bytes");
        lineRef(a);
        tunnelCloseFrom(f.next, a);
        twfRequire(! lineIsAlive(a) && ls->udp_destination_count == 1 && lineIsAlive(f.line),
                   "backend Finish retained entry or killed carrier");
        lineUnref(a);
        sendPacket(&f, &tx, 0, ipv6, false);
        twfRequire(f.init_count == 3 && ls->udp_destination_count == 2, "backend not recreated");
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

static line_t  *observed_backends[2];
static unsigned nested_calls;

static void packetSetup(est_fixture_t *f, vmess_body_ctx_t *tx, unsigned destinations)
{
    setup(f, 1000);
    customRequest(f, 3, 13, true, true);
    twfRequire(vmessBodyInit(tx, vector_key, vector_iv, 3, 13, 2, true, kVmessCounterWrap) == kWCryptoOk,
               "packetaddr runtime sender initialization failed");
    for (unsigned index = 0; index < destinations; ++index)
        sendPacket(f, tx, index, false, false);
    vmessserver_lstate_t *ls = lineGetState(f->line, f->node);
    for (unsigned index = 0; index < destinations; ++index)
    {
        observed_backends[index] = ls->udp_destinations[index];
        lineRef(observed_backends[index]);
    }
}

static void releaseObservedBackend(est_fixture_t *f, unsigned index)
{
    line_t *backend = observed_backends[index];
    twfRequire(backend != NULL && ! lineIsAlive(backend), "owned backend survives callback/owner drain");
    twfRequireLineStateZeroed(backend, f->node, "owned backend retains state after close");
    twfRequireEqualU32(twfLineRefCount(backend), 1, "owned backend leaked an association/callback reference");
    lineUnref(backend);
    observed_backends[index] = NULL;
}

static void parentFinishFromBackend(est_fixture_t *f, line_t *backend)
{
    f->on_init = f->on_up = NULL;
    observed_backends[0]  = backend;
    lineRef(backend);
    requestWireClose(f);
    twfRequire(lineIsAlive(backend), "wire loss entered the active backend callback");
}

static void packetaddrParentFinish(void)
{
    for (unsigned during_payload = 0; during_payload < 2; ++during_payload)
    {
        est_fixture_t    f;
        vmess_body_ctx_t tx = {0};
        packetSetup(&f, &tx, 0);
        if (during_payload)
            f.on_up = parentFinishFromBackend;
        else
            f.on_init = parentFinishFromBackend;
        sendPacket(&f, &tx, 0, false, false);
        twfRequire(! lineIsAlive(f.line) && f.down_finish_count == 0 && f.up_finish_count == 1 && f.up_len == 1,
                   "queued parent loss overtook previously submitted backend data or reflected Finish");
        releaseObservedBackend(&f, 0);
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

static void failBackendInit(est_fixture_t *f, line_t *backend)
{
    f->on_init = NULL;
    twfRequire(lineGetRoutingContext(backend)->local_listener_port == 8443 &&
                   lineGetSourceAddressContext(backend)->port == 1357 && lineGetAuthenticatedPassword(backend) != NULL,
               "packetaddr protected Init missed source/listener/authenticated context");
    observed_backends[0] = backend;
    lineRef(backend);
    tunnelCloseFrom(f->next, backend);
    twfRequire(! lineCanStartWork(backend, f->next) && lineIsAlive(backend),
               "failed Init kept admitting work or reclaimed the active backend");
}

static void packetaddrFailedInit(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 0);
    lineGetRoutingContext(f.line)->local_listener_port = 8443;
    addresscontextSetPort(lineGetSourceAddressContext(f.line), 1357);
    sendPacket(&f, &tx, 1, false, false);
    vmessserver_lstate_t *ls      = lineGetState(f.line, f.node);
    line_t               *healthy = ls->udp_destinations[0];
    f.on_init = failBackendInit;
    sendPacket(&f, &tx, 0, false, false);
    twfRequire(lineIsAlive(f.line) && ls->udp_destination_count == 1 && f.up_len == 1 && f.init_count == 2 &&
                   healthy == ls->udp_destinations[0],
               "failed packetaddr backend Init killed carrier, sibling or retained entry/payload");
    sendPacket(&f, &tx, 1, false, false);
    sendPacket(&f, &tx, 0, false, false);
    const uint8_t expected[] = {1, 1, 0};
    twfRequire(lineIsAlive(f.line) && f.init_count == 3 && ls->udp_destination_count == 2 &&
                   f.up_len == sizeof(expected) && memoryEqual(f.up, expected, sizeof(expected)) &&
                   healthy == ls->udp_destinations[0] && ls->udp_destinations[1] != observed_backends[0],
               "failed packetaddr backend was not recreated independently");
    releaseObservedBackend(&f, 0);
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static vmess_body_ctx_t *delayed_packet;
static input_result_t    retireWithInput(tunnel_t *owner, line_t *backend, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(backend, trigger);
    owner->fnPayloadU = estPayload;
    est_fixture_t *f = estContext(owner);
    tunnelPrevDownstreamPayload(owner, backend, estBytes(backend, "old", 3));
    for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(owner, backend);
    tunnelCloseFrom(owner, backend);
    sealSend(f, delayed_packet, (const uint8_t *) "new", 3);
    return kInputReady;
}

/* Leave one earlier handoff queued across the yield. The writer can see
 * the pressure release before that last empty handoff reaches the wire. */
static void releaseBehindWrites(est_fixture_t *f, line_t *wire)
{
    f->on_down = NULL;
    tunnelReleaseDownstreamInput(f->prev, wire);
    for (unsigned i = 0; i <= kTunnelDispatchQuantum; ++i)
        tunnelDownstreamPayload(f->prev, wire, estBytes(wire, "", 0));
}

static void releaseWithQueuedHandoff(est_fixture_t *f)
{
    f->on_down = releaseBehindWrites;
    tunnelDownstreamPayload(f->prev, f->line, estBytes(f->line, "", 0));
    twfRequire(lineQueuedPayloadCount(f->line, false) == 1 && ! tunnelConsumerPaused(f->node, f->line, false),
               "wire handoff did not wait independently of pressure");
}

static void nativeUdpPermission(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, true);
    vmessserver_lstate_t *wire    = lineGetState(f.line, f.node);
    line_t               *backend = wire->udp_remote_line;
    twfRequire(backend != NULL, "native UDP permission test needs a live remote");
    est_backend_blocked = est_backend_ready = countNextPermission;

    // There are no replies to wake the writer. Resume still owes a
    // notification to a paused backend once the wire can accept output.
    tunnelHoldPressure(f.prev, f.line, false);
    releaseWithQueuedHandoff(&f);
    twfRequire(f.pause_count == 1 && tunnelConsumerPaused(f.next, backend, false) &&
                   tunnelRetryPending(f.node, f.line, false) && ! bufferqueueGetEntryCount(&wire->pending_down),
               "native UDP Resume bypassed a queued handoff or lost its wake");

    // A second Pause and backend replacement both precede the wake.
    tunnelHoldPressure(f.prev, f.line, false);
    lineRef(backend);
    tunnelCloseFrom(f.next, backend);
    sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
    settle(&f);
    twfRequire(! lineIsAlive(backend) && wire->udp_remote_line && wire->udp_remote_line != backend &&
                   f.pause_count == 2 && tunnelConsumerPaused(f.next, wire->udp_remote_line, false) &&
                   tunnelRetryPending(f.node, f.line, false),
               "the earlier handoff released a renewed hold on the replacement");
    twfReleaseObservedLine(backend);
    tunnelReleaseInput(f.prev, f.line, false);
    settle(&f);
    twfRequire(f.pause_count == 3 && ! tunnelConsumerPaused(f.next, wire->udp_remote_line, false) &&
                   ! tunnelRetryPending(f.node, f.line, false) && ! f.down_len,
               "native UDP did not return permission to the current backend exactly once");
    closeFixture(&f);
}

static void nativeReplacement(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, true);
    vmess_body_ctx_t tx = {0};
    twfRequire(vmessBodyInit(&tx, vector_key, vector_iv, 3, 13, 2, true, kVmessCounterWrap) == kWCryptoOk,
               "native sender setup failed");
    vmessserver_lstate_t *ls  = lineGetState(f.line, f.node);
    line_t               *old = ls->udp_remote_line;
    lineRef(old);
    f.next->fnPayloadU = retireWithInput;
    delayed_packet    = &tx;
    tunnelUpstreamPayload(f.next, old, estBytes(old, "", 0));
    delayed_packet = NULL;
    twfRequire(ls->waiting_for_remote && ls->udp_remote_line == old && tunnelInputBytes(f.node, f.line, true) &&
                   ! f.up_len && f.init_count == 1 && lineRunnableEventCount(old),
               "native replacement assigned input before retirement");
    settle(&f);
    twfRequire(! lineIsAlive(old) && ! ls->waiting_for_remote && ls->udp_remote_line && ls->udp_remote_line != old &&
                   f.init_count == 2 && ! tunnelInputBytes(f.node, f.line, true) &&
                   ! lineInputCost(f.line, true).charge && f.up_len == 3 && memoryEqual(f.up, "new", 3),
               "old reply or old Finish crossed into replacement");
    verifyResponse(&f, (const uint8_t *) "old", 3, false);
    twfReleaseObservedLine(old);
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void closeWireFromServiceEst(est_fixture_t *f, line_t *wire)
{
    twfRequire(wire == f->line, "service Est exposed its exact line to the wire owner");
    parentFinishFromBackend(f, tcpService(f));
}

static void establishServiceAtInit(est_fixture_t *f, line_t *service)
{
    tunnelPrevDownstreamEst(f->next, service);
}

static void pauseWireFromEst(est_fixture_t *f, line_t *wire)
{
    twfRequire(wire == f->line, "branch Est did not reach the wire");
    tunnelHoldPressure(f->prev, wire, false);
    twfRequire(! tunnelCanSend(f->node, wire, false) || tunnelConsumerPaused(f->node, wire, false),
               "Est did not publish the wire hold");
}

static input_result_t consumeFiller(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard owner;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void establishAfterYield(est_fixture_t *f, line_t *service)
{
    f->prev->fnPayloadU = consumeFiller;
    for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
        tunnelUpstreamPayload(f->prev, f->line, estBytes(f->line, "", 0));
    establishServiceAtInit(f, service);
}

static void resumeWireFromEst(est_fixture_t *f, line_t *wire)
{
    tunnelReleaseInput(f->prev, wire, false);
}

static void rejectServiceAtInit(est_fixture_t *f, line_t *service)
{
    establishAfterYield(f, service);
    tunnelCloseFrom(f->next, service);
}

static unsigned service_resumes;
static void     recordServiceResume(tunnel_t *t, line_t *service)
{
    twfRequire(service == tcpService(estContext(t)), "Resume targeted a different service");
    ++service_resumes;
}

static void yieldedServicePressure(void)
{
    for (unsigned mode = 0; mode < 5; ++mode)
    {
        const bool    finish = mode == 1, resume = mode == 2, reject = mode == 3, cancel = mode == 4;
        est_fixture_t f;
        setup(&f, 1000);
        service_resumes   = 0;
        est_backend_ready = recordServiceResume;
        f.on_init = reject ? rejectServiceAtInit : establishAfterYield;
        f.on_est  = resume ? resumeWireFromEst : pauseWireFromEst;
        tunnelHoldPressure(f.prev, f.line, false);
        uint8_t input[sizeof(vector_request) + sizeof(vector_frame_3_13_0)];
        memoryCopy(input, vector_request, sizeof(vector_request));
        memoryCopy(input + sizeof(vector_request), vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
        sendBytes(&f, input, sizeof(input));
        waitInitialized(&f);
        if (reject)
            twfRequire(! f.pause_count && ! f.up_len, "a rejected service received input");
        else
            twfRequire(lineRunnableEventCount(f.line) && f.pause_count == 1 && ! service_resumes && f.up_len == 11 &&
                           memoryEqual(f.up, "Hello VMess", 11),
                       "service input waited for unrelated wire work or overtook the saved Pause");
        if (finish)
            tunnelCloseFrom(f.prev, f.line);
        else if (cancel)
            tunnelFailLine(f.prev, f.line);
        settle(&f);
        if (finish)
            twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && f.up_finish_count == 1 && f.up_len == 11,
                       "source Finish discarded or repeated authenticated input");
        else if (cancel || reject)
            twfRequire(! lineIsAlive(f.line) && f.up_len == (reject ? 0U : 11U) && f.pause_count == ! reject,
                       "a closed wire restarted service input or pressure");
        else
            twfRequire(f.est_count == 1 && f.pause_count == 1 && service_resumes == resume && f.up_len == 11 &&
                           memoryEqual(f.up, "Hello VMess", 11),
                       "a late Est reaction lost the service body or changed receiver permission");
        closeFixture(&f);
    }
}

static void inFlightServiceReply(tunnel_t *next, line_t *service)
{
    /* A read already in flight can finish as the service receives Pause. */
    tunnelPrevDownstreamPayload(next, service, estBytes(service, "R", 1));
}

static void parkedUploadDuringWireClose(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        const bool    close_wire = mode != 0, reply = mode != 1;
        est_fixture_t f;
        setup(&f, 1000);
        sendRequest(&f, false);
        line_t *service = tcpService(&f);
        lineRef(service);
        tunnelHoldUpstreamInput(f.next, service);
        sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
        twfRequire(! f.up_len && tunnelReceiverPayloadPending(f.next, service, true),
                   "missing accepted upload at the service gate");

        /* Pause crosses to the service on its next turn. The wire can
         * seal its return edge before VMess receives that wire's Finish. */
        if (reply)
            est_backend_blocked = inFlightServiceReply;
        wloopEnterOperation();
        tunnelHoldPressure(f.prev, f.line, false);
        if (close_wire)
            tunnelCloseFrom(f.prev, f.line);
        wloopLeaveOperation(f.env.loop);
        settle(&f);
        twfRequire(! f.line->aborting && ! service->aborting && tunnelReceiverPayloadPending(f.next, service, true) &&
                       ! f.up_finish_count,
                   "an obsolete reply canceled the parked service upload");
        if (close_wire)
            twfRequire(! f.down_len, "reply reached the departed wire reader");
        else
        {
            verifyResponse(&f, (const uint8_t *) "R", 1, false);
            tunnelReleaseInput(f.prev, f.line, false);
        }
        tunnelReleaseUpstreamInput(f.next, service);
        if (! close_wire)
            tunnelCloseFrom(f.prev, f.line);
        settle(&f);
        twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(service) && ! f.line->aborting && ! service->aborting &&
                       f.up_len == 11 && memoryEqual(f.up, "Hello VMess", 11) && f.up_finish_count == 1 &&
                       ! f.down_finish_count,
                   "service lost its upload or failed to finish once");
        twfReleaseObservedLine(service);
        closeFixture(&f);
    }
}

static unsigned records_until_wire_close;

static input_result_t closeWireDuringResponse(tunnel_t *owner, line_t *wire, input_t *input)
{
    sbuf_t        *frame = inputTake(input);
    est_fixture_t *f = estContext(owner);
    twfRequire(records_until_wire_close && sbufGetLength(frame) > VMESS_TCP_RECORD_SIZE,
               "unexpected response record at wire close");
    lineReuseBuffer(wire, frame);
    if (--records_until_wire_close)
        return kInputReady;
    /* A burst of small reads keeps Finish behind two complete uploads. */
    for (size_t i = 0; i < sizeof(vector_frame_3_13_0); ++i)
        sendBytes(f, vector_frame_3_13_0 + i, 1);
    for (size_t i = 0; i < sizeof(vector_frame_3_13_1); ++i)
        sendBytes(f, vector_frame_3_13_1 + i, 1);
    twfRequire(lineRunnableEventCount(wire) > kTunnelDispatchQuantum, "uploads did not span a dispatch turn");
    tunnelCloseFrom(owner, wire);
    return kInputReady;
}

static void closeWireAfterRecords(unsigned records)
{
    est_fixture_t f;
    setup(&f, 1000);
    sendRequest(&f, false);
    line_t *service = tcpService(&f);
    lineRef(service);
    tunnelHoldUpstreamInput(f.next, service);
    f.prev->fnPayloadD                           = closeWireDuringResponse;
    records_until_wire_close                     = records;
    uint8_t input[2 * VMESS_TCP_RECORD_SIZE + 1] = {0};
    tunnelPrevDownstreamPayload(f.next, service, estBytes(service, input, records * VMESS_TCP_RECORD_SIZE + 1));
    settle(&f);
    twfRequire(! records_until_wire_close && ! f.line->aborting && ! service->aborting &&
                   tunnelReceiverPayloadPending(f.next, service, true) && ! f.up_finish_count,
               "obsolete response suffix canceled the parked service uploads");
    tunnelReleaseUpstreamInput(f.next, service);
    settle(&f);
    twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(service) && f.up_finish_count == 1 && ! f.down_finish_count &&
                   f.up_len == 42 && memoryEqual(f.up, "Hello VMess", 11),
               "service lost its uploads or failed to finish once");
    for (unsigned i = 0; i < 31; ++i)
        twfRequire(f.up[11 + i] == i, "the second upload changed");
    twfReleaseObservedLine(service);
    closeFixture(&f);
}

static void parkedUploadWithResponseSuffix(void)
{
    /* The reader can leave before the writer wakes or inline during the
     * resumed write. In both cases the last reply byte is obsolete. */
    closeWireAfterRecords(1);
    closeWireAfterRecords(2);
}

static void branchStartupPause(void)
{
    const vmessserver_phase_t branches[] = {
        kVmessServerPhaseTcpEstablished, kVmessServerPhaseUdpEstablished, kVmessServerPhaseFallback};
    for (size_t i = 0; i < ARRAY_SIZE(branches); ++i)
    {
        est_fixture_t f;
        setup(&f, 1000);
        f.on_init = establishServiceAtInit;
        f.on_est  = pauseWireFromEst;
        /* The saved Pause precedes a new signal generated by Est. */
        tunnelHoldPressure(f.prev, f.line, false);
        twfRequire(f.pause_count == 0, "Pause reached an uninitialized branch");
        if (branches[i] == kVmessServerPhaseFallback)
        {
            vmessserver_tstate_t *ts                   = tunnelGetState(f.node);
            ts->fallback_tunnel                        = f.next;
            const uint8_t input[]                      = "unknown-vmess-prefix";
            sendBytes(&f, input, sizeof(input) - 1);
            waitInitialized(&f);
        }
        else
            sendRequest(&f, branches[i] == kVmessServerPhaseUdpEstablished);
        const vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
        twfRequire(ls->phase == branches[i] && f.est_count == 1, "incorrect branch reached Est during Init");
        twfRequire(f.pause_count == 1, "branch did not inherit receiver pressure");
        tunnelHoldPressure(f.prev, f.line, false);
        twfRequire(f.pause_count == 1, "repeated hold changed application permission");
        tunnelReleaseInput(f.prev, f.line, false);
        closeFixture(&f);
    }
}

static void closeWireFromServicePermission(tunnel_t *t, line_t *service)
{
    parentFinishFromBackend(estContext(t), service);
}

static void tcpServiceStartupAndWireReentry(void)
{
    for (unsigned boundary = 0; boundary < 5; ++boundary)
    {
        est_fixture_t f;
        setup(&f, 1000);
        lineGetRoutingContext(f.line)->local_listener_port = 8443;
        addresscontextSetPort(lineGetSourceAddressContext(f.line), 1357);
        if (boundary == 0)
            f.on_init = failBackendInit;
        else if (boundary == 1)
            f.on_init = parentFinishFromBackend;
        else if (boundary == 2)
            f.on_up = parentFinishFromBackend;
        else if (boundary == 3)
        {
            est_backend_blocked = closeWireFromServicePermission;
            tunnelHoldPressure(f.prev, f.line, false);
        }
        else
        {
            f.on_init = establishServiceAtInit;
            f.on_est  = closeWireFromServiceEst;
        }
        sendRequest(&f, false);
        if (boundary == 2)
            sendBytes(&f, vector_frame_3_13_0, sizeof(vector_frame_3_13_0));
        twfRequire(! lineIsAlive(f.line) && f.init_count == 1 && f.up_finish_count == (boundary != 0) &&
                       f.down_finish_count == (boundary == 0) &&
                       ((vmessserver_tstate_t *) tunnelGetState(f.node))->owned_backends[0] == NULL,
                   "TCP Init/Est/Payload/pressure close reflected or retained the service");
        releaseObservedBackend(&f, 0);
        closeFixture(&f);
    }
}

/* Four one-byte IPv4 replies reach high water and two reach low water.
 * Size just one dimension of the empty response FIFO for each case. */
static buffer_budget_cost_t packetReplyBudget(est_fixture_t *f, bool by_charge)
{
    vmessserver_lstate_t *wire   = lineGetState(f->line, f->node);
    buffer_pool_t        *pool   = lineGetBufferPool(f->line);
    const size_t          size   = vmessPacketAddrHeaderSize(&(vmess_packet_addr_t) {.address_type = 1}) + 1;
    sbuf_t               *sample = bufferpoolGetBestFit(pool, size, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(sample, (uint32_t) size);
    const buffer_budget_cost_t unit = bufferbudgetGetCost(sample);
    lineReuseBuffer(f->line, sample);
    buffer_budget_cost_t limits = bufferbudgetGetLimits(&wire->response_budget);
    if (by_charge)
        limits.charge = 8 * unit.charge;
    else
        limits.bytes = 8 * unit.bytes;
    twfRequire(! bufferbudgetGetUsage(&wire->response_budget).charge, "response budget already in use");
    bufferqueueDestroy(&wire->pending_down);
    bufferbudgetInit(&wire->response_budget, limits);
    bufferqueueAttachBudget(&wire->pending_down, &wire->response_budget);
    return unit;
}

static void checkPacketPause(tunnel_t *t, line_t *backend)
{
    est_fixture_t *f = estContext(t);
    twfRequire(tunnelInputGated(f->node, backend, false), "packetaddr Pause preceded the writer gate");
    ++f->pause_count;
}

static void addPacketDestination(est_fixture_t *f, vmess_body_ctx_t *tx)
{
    const vmessserver_lstate_t *wire = lineGetState(f->line, f->node);
    sendPacket(f, tx, 1, false, false);
    twfRequire(lineIsAlive(f->line) && f->init_count == 2 && wire->udp_destinations[1],
               "wire pressure prevented destination startup");
    observed_backends[1] = wire->udp_destinations[1];
    lineRef(observed_backends[1]);
}

static buffer_budget_cost_t fillPacketReplies(est_fixture_t *f, vmess_body_ctx_t *tx, bool create, bool by_charge)
{
    packetSetup(f, tx, create ? 1 : 2);
    const buffer_budget_cost_t unit   = packetReplyBudget(f, by_charge);
    vmessserver_lstate_t      *wire   = lineGetState(f->line, f->node);
    line_t                    *writer = observed_backends[0];
    est_backend_blocked               = checkPacketPause;
    tunnelHoldPressure(f->prev, f->line, false);
    for (unsigned i = 0; i < 4; ++i)
    {
        twfRequire(! f->pause_count && ! tunnelInputGated(f->node, writer, false),
                   "packetaddr producer stopped below high water");
        tunnelPrevDownstreamPayload(f->next, writer, estBytes(writer, &"ABCD"[i], 1));
    }
    settle(f);
    const buffer_budget_cost_t used = bufferbudgetGetUsage(&wire->response_budget);
    twfRequire(f->pause_count == (create ? 1U : 2U) && tunnelInputGated(f->node, writer, false) && ! f->down_len &&
                   used.bytes == 4 * unit.bytes && used.charge == 4 * unit.charge,
               "packetaddr did not hold every writer at the exact response threshold");
    if (create)
        addPacketDestination(f, tx);
    else
    {
        line_t *other = observed_backends[1];
        twfRequire(tunnelInputGated(f->node, other, false) && tunnelConsumerPaused(f->next, other, false),
                   "high water left an idle sibling writable");
        // The sibling can still finish a batch accepted before the hold.
        tunnelPrevDownstreamPayload(f->next, other, estBytes(other, "E", 1));
        twfRequire(tunnelReceiverPayloadPending(f->node, other, false), "reply at high water escaped its WW input");
    }
    settle(f);
    twfRequire(f->pause_count == 2 && tunnelInputGated(f->node, observed_backends[1], false) &&
                   bufferqueueGetEntryCount(&wire->pending_down) == 4,
               "new or newly active destination did not inherit shared pressure");
    return unit;
}

static void closeBackendsFromPermission(tunnel_t *t, line_t *backend)
{
    est_fixture_t *f = estContext(t);
    twfRequire(nested_calls < 2 && backend == observed_backends[nested_calls] && lineTunnelIsAttached(backend, t),
               "permission entered a retired or incorrect backend");
    ++nested_calls; // Sibling close cancels its now obsolete decision.
    tunnelCloseFrom(f->next, observed_backends[1]);
    tunnelCloseFrom(f->next, backend);
    tunnelReleaseInput(f->prev, f->line, false);
}

static void finishParentFromPermission(tunnel_t *t, line_t *backend)
{
    est_fixture_t *f = estContext(t);
    twfRequire(nested_calls < 2 && backend == observed_backends[nested_calls] && lineTunnelIsAttached(backend, t),
               "permission entered a retired or incorrect backend");
    if (++nested_calls != 1)
        return;
    for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(f->prev, f->line);
    requestWireClose(f);
}

static void packetaddrPermissionReentry(void)
{
    for (unsigned finish_parent = 0; finish_parent < 2; ++finish_parent)
    {
        est_fixture_t    f;
        vmess_body_ctx_t tx = {0};
        discard          fillPacketReplies(&f, &tx, true, false);
        nested_calls     = 0;
        est_backend_ready = finish_parent ? finishParentFromPermission : closeBackendsFromPermission;
        tunnelReleaseInput(f.prev, f.line, false);
        settle(&f);
        twfRequire(nested_calls == (finish_parent ? 2 : 1) && lineIsAlive(f.line) == ! finish_parent,
                   "a live member lost its pending permission or carrier close was ignored");
        if (! finish_parent)
        {
            vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
            twfRequire(ls->udp_destination_count == 0 && ! tunnelConsumerPaused(f.node, f.line, false) &&
                           ! bufferbudgetGetUsage(&ls->response_budget).charge,
                       "nested backend closure stranded permission dispatcher");
            const unsigned    destinations[] = {0, 0, 0, 0};
            const char *const replies[]      = {"A", "B", "C", "D"};
            verifyPacketReplies(&f, false, destinations, replies, ARRAY_SIZE(destinations));
        }
        releaseObservedBackend(&f, 0);
        releaseObservedBackend(&f, 1);
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

static void blockAfterPacketReply(est_fixture_t *f, line_t *wire)
{
    f->on_down = NULL;
    tunnelHoldDownstreamInput(f->prev, wire);
}

static unsigned packet_resumes;

static void checkPacketResume(tunnel_t *t, line_t *backend)
{
    est_fixture_t *f     = estContext(t);
    unsigned       index = backend == observed_backends[1];
    twfRequire(backend == observed_backends[index] && ! (packet_resumes & (1U << index)) &&
                   ! tunnelInputGated(f->node, backend, false) &&
                   ! tunnelReceiverPayloadPending(f->node, backend, false),
               "packetaddr Resume was repeated or overtook parked backend input");
    packet_resumes |= 1U << index;
}

static void packetaddrReplyWatermarks(void)
{
    for (unsigned by_charge = 0; by_charge < 2; ++by_charge)
    {
        est_fixture_t               f;
        vmess_body_ctx_t            tx   = {0};
        const buffer_budget_cost_t  unit = fillPacketReplies(&f, &tx, false, by_charge);
        const vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
        packet_resumes                   = 0;
        est_backend_ready                = checkPacketResume;
        /* Reblock after the first two handoffs. Neither crossing low
         * water nor clearing the original Pause makes that gate writable. */
        for (unsigned remaining = 3; remaining >= 2; --remaining)
        {
            f.on_down = blockAfterPacketReply;
            if (remaining == 3)
                tunnelReleaseInput(f.prev, f.line, false);
            else
                tunnelReleaseDownstreamInput(f.prev, f.line);
            settle(&f);
            const buffer_budget_cost_t used = bufferbudgetGetUsage(&wire->response_budget);
            twfRequire(! packet_resumes && ! lineQueuedPayloadCount(f.line, false) &&
                           used.bytes == remaining * unit.bytes && used.charge == remaining * unit.charge &&
                           tunnelReceiverPayloadPending(f.node, observed_backends[1], false),
                       "reblocked packetaddr writer submitted a suffix or released a producer early");
        }
        tunnelReleaseDownstreamInput(f.prev, f.line);
        settle(&f);
        const unsigned    destinations[] = {0, 0, 0, 0, 1};
        const char *const replies[]      = {"A", "B", "C", "D", "E"};
        verifyPacketReplies(&f, false, destinations, replies, ARRAY_SIZE(destinations));
        const vmessserver_tstate_t *ts = tunnelGetState(f.node);
        twfRequire(packet_resumes == 3 && f.pause_count == 2 && ! bufferbudgetGetUsage(&wire->response_budget).charge &&
                       atomicLoadU64Relaxed(&ts->stats.tx_application_bytes) == 5,
                   "packetaddr replies stranded a hold or lost application accounting");
        tunnelCloseFrom(f.prev, f.line);
        releaseObservedBackend(&f, 0);
        releaseObservedBackend(&f, 1);
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

static void packetaddrBackendFinishesWithParkedReply(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    discard          fillPacketReplies(&f, &tx, false, false);
    packet_resumes    = 0;
    est_backend_ready = checkPacketResume;
    tunnelCloseFrom(f.next, observed_backends[1]);
    settle(&f);
    twfRequire(lineIsAlive(observed_backends[1]) && ! f.down_len, "backend Finish overtook its parked reply");
    tunnelReleaseInput(f.prev, f.line, false);
    settle(&f);
    const unsigned    destinations[] = {0, 0, 0, 0, 1};
    const char *const replies[]      = {"A", "B", "C", "D", "E"};
    verifyPacketReplies(&f, false, destinations, replies, ARRAY_SIZE(destinations));
    twfRequire(packet_resumes == 1 && lineIsAlive(f.line) && ! observed_backends[1]->aborting,
               "backend Finish reflected Resume or failed the shared wire");
    releaseObservedBackend(&f, 1);
    tunnelCloseFrom(f.prev, f.line);
    releaseObservedBackend(&f, 0);
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void packetaddrCloseWithParkedReply(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    discard          fillPacketReplies(&f, &tx, false, false);
    tunnelCloseFrom(f.prev, f.line);
    settle(&f);
    twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && ! f.down_len && f.up_finish_count == 2,
               "closing the wire delivered a stale reply or left backend Finish blocked");
    releaseObservedBackend(&f, 0);
    releaseObservedBackend(&f, 1);
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void packetaddrPermissionWhileWriting(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 1);
    est_backend_ready             = countNextPermission;
    vmessserver_lstate_t *wire    = lineGetState(f.line, f.node);
    line_t               *first   = observed_backends[0];
    tunnelHoldPressure(f.prev, f.line, false);
    addPacketDestination(&f, &tx);
    line_t *second = observed_backends[1];
    twfRequire(! f.pause_count && ! tunnelInputGated(f.node, first, false) && ! tunnelInputGated(f.node, second, false),
               "a wire Pause stopped an idle packetaddr destination below high water");
    tunnelPrevDownstreamPayload(f.next, first, estBytes(first, "one", 3));
    tunnelPrevDownstreamPayload(f.next, second, estBytes(second, "two", 3));
    twfRequire(! f.down_len && ! f.pause_count && tunnelRetryPending(f.node, f.line, false) &&
                   bufferqueueGetEntryCount(&wire->pending_down) == 2,
               "wire Pause stopped reply admission or let a fresh reply bypass the writer");

    /* A renewed Pause wins even after the older handoff settles. */
    releaseWithQueuedHandoff(&f);
    twfRequire(! f.down_len && lineQueuedPayloadCount(f.line, false) == 1 &&
                   bufferqueueGetEntryCount(&wire->pending_down) == 2,
               "wire Resume pushed a reply past an earlier handoff");
    tunnelHoldPressure(f.prev, f.line, false);
    settle(&f);
    twfRequire(! f.down_len && ! f.pause_count, "an earlier Resume escaped a renewed wire Pause");
    f.on_down = blockAfterPacketReply;
    tunnelReleaseInput(f.prev, f.line, false);
    settle(&f);
    twfRequire(f.down_len && ! lineQueuedPayloadCount(f.line, false) &&
                   bufferqueueGetEntryCount(&wire->pending_down) == 1,
               "the writer passed a second reply through a reblocked destination");
    tunnelReleaseDownstreamInput(f.prev, f.line);
    settle(&f);
    const unsigned    destinations[] = {0, 1};
    const char *const replies[]      = {"one", "two"};
    verifyPacketReplies(&f, false, destinations, replies, ARRAY_SIZE(destinations));
    twfRequire(! f.pause_count && ! tunnelRetryPending(f.node, f.line, false) &&
                   ! bufferbudgetGetUsage(&wire->response_budget).charge,
               "a small burst signaled the backends or retained a reply or wake");
    tunnelCloseFrom(f.prev, f.line);
    releaseObservedBackend(&f, 0);
    releaseObservedBackend(&f, 1);
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static vmess_body_ctx_t *source_resume_sender;
static unsigned          source_resume_count;

static void recreateBackendFromSourceResume(tunnel_t *t, line_t *carrier)
{
    est_fixture_t *f = estContext(t);
    twfRequire(carrier == f->line && lineIsAlive(carrier), "source Resume used a retired carrier");
    twfRequire(++source_resume_count == 1, "backend closure restarted the source repeatedly");
    sendPacket(f, source_resume_sender, 0, false, false);
}

static void packetaddrRequestedQuiesceAllowsResume(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 1);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
    source_resume_sender     = &tx;
    source_resume_count      = 0;
    static twf_flow_probe_t source;
    twfProbeFlow(&source, f.prev, f.line, true, NULL, recreateBackendFromSourceResume);
    tunnelHoldPressure(f.next, observed_backends[0], true);
    twfRequire(ls->paused_backends && tunnelConsumerPaused(f.prev, f.line, true), "backend did not pause its carrier");

    wloopRequestQuiesce(f.env.loop);
    twfRequire(! wloopIsQuiescing(f.env.loop), "a request closed admission inside the final turn");
    tunnelCloseFrom(f.next, observed_backends[0]);
    twfRequire(source_resume_count == 1 && f.init_count == 2 && f.up_len == 2 && lineIsAlive(f.line) &&
                   ls->udp_destination_count == 1 && ts->owned_backends[0] != NULL,
               "request-only final turn suppressed Resume or its synchronous packet");
    observed_backends[1] = ls->udp_destinations[0];
    lineRef(observed_backends[1]);

    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && ts->owned_backends[0] == NULL && f.up_finish_count == 1 &&
                   f.down_finish_count == 0 && source_resume_count == 1,
               "carrier Finish did not settle the replacement without reflection or restart");
    twfRequireLineStateZeroed(f.line, f.node, "carrier Finish retained request-only state");

    twfRequireEqualU32(twfLineRefCount(f.line), 1, "replacement retained its carrier reference");
    releaseObservedBackend(&f, 0);
    releaseObservedBackend(&f, 1);
    twfRequireNoLeakedBuffers();
    source_resume_sender = NULL;
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void packetaddrStoppedSourceSettlesFinalPayload(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 1);
    vmessserver_tstate_t *ts = tunnelGetState(f.node);
    vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
    source_resume_sender     = &tx;
    source_resume_count      = 0;
    static twf_flow_probe_t source;
    twfProbeFlow(&source, f.prev, f.line, true, NULL, recreateBackendFromSourceResume);
    tunnelHoldPressure(f.next, observed_backends[0], true);
    twfRequire(ls->paused_backends && tunnelConsumerPaused(f.prev, f.line, true), "backend did not pause its carrier");

    wloopRequestQuiesce(f.env.loop);
    wloopBeginQuiesce(f.env.loop);

    /* The loop has closed but neither the dispatcher nor the VMess worker
     * hook has quiesced. Refuse the handoff before entering the parser. */
    const uint64_t before = atomicLoadU64Relaxed(&ts->stats.rx_application_bytes);
    twfRequire(sendPacket(&f, &tx, 1, false, false) == kTunnelPayloadRefused && lineIsAlive(f.line) &&
                   ls->udp_destination_count == 1 && f.init_count == 1 && f.up_len == 1 &&
                   atomicLoadU64Relaxed(&ts->stats.rx_application_bytes) == before,
               "loop closure admitted a final packet before worker quiescence");

    quiesceServer(&f);
    drainServer(&f);
    twfRequire(wloopIsQuiescing(f.env.loop) && source_resume_count == 0 && f.init_count == 1 && ! f.up_finish_count &&
                   lineIsAlive(f.line) && ls->udp_destination_count == 0 && ts->owned_backends[0] == NULL &&
                   twfComponentTimers(f.env.loop) == 0,
               "worker Stop restarted the paused source or retained its backend/deadline");

    twfRequire(sendPacket(&f, &tx, 0, false, false) == kTunnelPayloadRefused && lineIsAlive(f.line) &&
                   f.init_count == 1 && f.up_len == 1 && ls->udp_destination_count == 0 && ! ts->owned_backends[0] &&
                   ! source_resume_count && atomicLoadU64Relaxed(&ts->stats.rx_application_bytes) == before,
               "worker Stop allowed a final packet to recreate a backend");

    /* The source owner's Stop can follow the VMess worker's Stop. */
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && ts->owned_backends[0] == NULL && ! f.up_finish_count &&
                   f.down_finish_count == 0 && source_resume_count == 0 && twfComponentTimers(f.env.loop) == 0,
               "source drain retained a backend or sent Finish");
    twfRequireLineStateZeroed(f.line, f.node, "source drain retained cleanup state");

    twfRequireEqualU32(twfLineRefCount(f.line), 1, "final backend retained its carrier reference");
    releaseObservedBackend(&f, 0);
    twfRequireNoLeakedBuffers();
    source_resume_sender = NULL;
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static input_result_t submitLastPacket(tunnel_t *source, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    est_fixture_t *f = estContext(source);
    twfRequire(line == f->line, "last packet used wrong source");
    sendPacket(f, delayed_packet, 0, false, false);
    return kInputReady;
}

static input_result_t queuePacketBackend(tunnel_t *source, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    /* Create the backend at the very last delivery of this turn.
     * Earlier source backlog alone cannot keep another line from running. */
    source->fnPayloadU = submitLastPacket;
    for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(source, line);
    tunnelUpstreamPayload(source, line, estBytes(line, "", 0));
    return kInputReady;
}

static void packetaddrPendingInitAtWorkerDrain(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 0);
    vmessserver_tstate_t *ts   = tunnelGetState(f.node);
    vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
    delayed_packet             = &tx;
    f.prev->fnPayloadU         = queuePacketBackend;
    f.prev->fnEstD             = estFlow;
    tunnelUpstreamPayload(f.prev, f.line, estBytes(f.line, "", 0));
    delayed_packet  = NULL;
    line_t *pending = wire->udp_destinations[0];
    twfRequire(pending && lineRunnableEventCount(pending) && lineQueuedPayloadCount(pending, true) == 1 &&
                   ! f.init_count && ! f.up_len && wloopDeferPending(&f.env.worker.dispatch.wake),
               "packetaddr Init did not queue across the yield");
    lineRef(pending);
    quiesceServer(&f);
    twfRequire(! wloopDeferPending(&f.env.worker.dispatch.wake) && lineIsAlive(pending),
               "quiescence ran or forgot the pending backend");
    drainServer(&f);
    twfRequire(! f.init_count && ! f.up_len && ! f.up_finish_count && ! ts->owned_backends[0] &&
                   ! wire->udp_destination_count && lineIsAlive(f.line),
               "dispatcher drain reached an uninitialized service or lost its carrier");
    twfReleaseObservedLine(pending);
    sendPacket(&f, &tx, 1, false, false);
    twfRequire(! ts->owned_backends[0] && ! f.init_count, "a stopped dispatcher admitted a fresh backend");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && ! f.down_finish_count, "worker drain reflected Finish");
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void flushPacketDuringFinish(tunnel_t *prev, line_t *wire)
{
    est_fixture_t *f = estContext(prev);
    twfRequire(wire == f->line, "final handoff lost wire identity");
    ++nested_calls;
    sendPacket(f, delayed_packet, 0, false, false);
    const vmessserver_tstate_t *ts = tunnelGetState(f->node);
    twfRequire(! ts->owned_backends[0] && ! atomicLoadU64Relaxed(&ts->stats.rx_application_bytes),
               "terminal handoff admitted a backend after worker drain");
}

static void packetaddrTerminalFlushDuringDrain(void)
{
    est_fixture_t f;
    setupServer(&f, 1000, true);
    customRequest(&f, 3, 13, true, true);
    vmess_body_ctx_t tx = {0};
    twfRequire(vmessBodyInit(&tx, vector_key, vector_iv, 3, 13, 2, true, kVmessCounterWrap) == kWCryptoOk,
               "late packetaddr sender setup");
    delayed_packet                        = &tx;
    nested_calls                          = 0;
    f.prev->fnFinishU                     = flushPacketDuringFinish;
    quiesceServer(&f);
    drainServer(&f);
    tunnelCloseFrom(f.prev->prev, f.line);
    twfRequire(! lineIsAlive(f.line) && ! nested_calls && ! f.init_count && ! f.up_len && ! f.up_finish_count,
               "worker-drain relay reached an uninitialized service");
    delayed_packet = NULL;
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void siblingFinishDuringDrain(tunnel_t *t, line_t *backend)
{
    est_fixture_t *f = estContext(t);
    ++f->up_finish_count;
    ++nested_calls;
    twfRequire(nested_calls == 1 && backend == observed_backends[0], "owner drain revisited retired backend");
    twfRequireLineStateZeroed(backend, f->node, "backend state survived outward Finish");
    line_t *sibling = observed_backends[1];
    twfRequire(lineIsAlive(sibling), "sibling was dead before its backend flushed an admitted reply");
    tunnelPrevDownstreamEst(t, sibling);
    tunnelPrevDownstreamPayload(t, sibling, estBytes(sibling, "tail", 4));
    tunnelCloseFrom(t, sibling);
    twfRequire(! lineCanStartWork(sibling, t), "competing sibling close left independent work open");
}

static void packetaddrDrainReentry(void)
{
    for (unsigned protocol_close = 0; protocol_close < 2; ++protocol_close)
    {
        est_fixture_t    f;
        vmess_body_ctx_t tx = {0};
        packetSetup(&f, &tx, 2);
        /* The second backend reports its first Est, then flushes its last
         * reply while the carrier is still closing the first backend. */
        nested_calls   = 0;
        f.next->fnFinishU = siblingFinishDuringDrain;
        if (protocol_close)
        {
            uint8_t eof[128];
            size_t  length;
            twfRequire(vmessBodySeal(&tx, NULL, 0, true, eof, sizeof(eof), &length) == kWCryptoOk,
                       "could not seal authenticated EOF");
            sendBytes(&f, eof, length);
        }
        else
        {
            tunnelCloseFrom(f.prev, f.line);
        }
        twfRequireEqualU32(f.est_count, 1, "late backend Est reached the closing carrier");
        twfRequire(! lineIsAlive(f.line) && f.up_finish_count == 1 && f.down_finish_count == protocol_close &&
                       f.down_len == 0 && nested_calls == 1 && f.init_count == 2 && f.up_len == 2 &&
                       ((vmessserver_tstate_t *) tunnelGetState(f.node))->owned_backends[0] == NULL,
                   "reentrant owner drain leaked a reply or retained ownership");
        releaseObservedBackend(&f, 0);
        releaseObservedBackend(&f, 1);
        vmessBodyDestroy(&tx);
        closeFixture(&f);
    }
}

static void checkBackendFinishDuringDrain(tunnel_t *t, line_t *backend)
{
    est_fixture_t *f = estContext(t);
    ++f->up_finish_count;
    twfRequire(nested_calls < 2 && backend == observed_backends[nested_calls],
               "owner drain revisited a retired backend");
    ++nested_calls;
    twfRequireLineStateZeroed(backend, f->node, "backend retains resources during outward Finish");
    twfRequire(! lineCanStartWork(f->line, f->node), "carrier still accepted work during backend Finish");
    twfRequireLineStateZeroed(f->line, f->node, "backend Finish ran before group detachment");
}

static void packetaddrSourceDrainsBackends(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 2);
    nested_calls   = 0;
    f.next->fnFinishU = checkBackendFinishDuringDrain;
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && nested_calls == 2 && f.init_count == 2 && f.up_len == 2 &&
                   ((vmessserver_tstate_t *) tunnelGetState(f.node))->owned_backends[0] == NULL,
               "source Finish did not complete owned-backend drain");

    releaseObservedBackend(&f, 0);
    releaseObservedBackend(&f, 1);
    vmessBodyDestroy(&tx);
    closeFixture(&f);
}

static void queueReplyAndRetireBackend(est_fixture_t *f, line_t *carrier)
{
    tunnelHoldDownstreamInput(f->prev, carrier);
    f->on_down      = NULL;
    line_t *backend = observed_backends[0];
    tunnelPrevDownstreamPayload(f->next, backend, estBytes(backend, "queued", 6));
    f->next->fnPayloadD = closeEndpoint;
    tunnelDownstreamPayload(f->next, backend, estBytes(backend, "", 0));
    /* Keep wire control work pending across the backend close. */
    for (unsigned i = 0; i < kVmessServerBurst; ++i)
        tunnelDownstreamEst(f->prev, carrier);
    twfRequire(lineIsAlive(backend) && lineRunnableEventCount(backend) >= 2, "backend reply did not queue");
}

static void packetaddrQueuedReplyOwnership(void)
{
    est_fixture_t    f;
    vmess_body_ctx_t tx = {0};
    packetSetup(&f, &tx, 2);
    addresscontextSetPort(lineGetDestinationAddressContext(observed_backends[0]), 9999);
    f.on_down = queueReplyAndRetireBackend;
    tunnelPrevDownstreamPayload(f.next, observed_backends[1], estBytes(observed_backends[1], "first", 5));
    const vmessserver_lstate_t *wire = lineGetState(f.line, f.node);
    twfRequire(! lineIsAlive(observed_backends[0]) && ! lineQueuedPayloadCount(f.line, false) &&
                   bufferqueueGetEntryCount(&wire->pending_down) == 1 &&
                   bufferbudgetGetUsage(&wire->response_budget).charge,
               "backend death discarded independently queued reply");
    tunnelReleaseDownstreamInput(f.prev, f.line);
    settle(&f);
    const unsigned    destinations[] = {1, 0};
    const char *const payloads[]     = {"first", "queued"};
    verifyPacketReplies(&f, false, destinations, payloads, ARRAY_SIZE(destinations));
    const vmessserver_tstate_t *ts = tunnelGetState(f.node);
    twfRequire(atomicLoadU64Relaxed(&ts->stats.tx_application_bytes) == 11,
               "queued packetaddr replies changed application byte accounting");
    twfRequire(lineIsAlive(f.line) &&
                   ((vmessserver_lstate_t *) lineGetState(f.line, f.node))->udp_destination_count == 1,
               "queued reply retirement killed carrier or retained map entry");
    releaseObservedBackend(&f, 0);
    vmessBodyDestroy(&tx);
    tunnelCloseFrom(f.prev, f.line);

    releaseObservedBackend(&f, 1);
    closeFixture(&f);
}

static void serverStrictReceive(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
        for (uint8_t security = 3; security <= 4; ++security)
        {
            est_fixture_t f;
            setup(&f, 1000);
            vmessserver_tstate_t *ts = tunnelGetState(f.node);
            ts->counter_policy       = kVmessCounterStrict;
            customRequest(&f, security, 29, udp, false);
            vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
            ls->input_crypto.counter = UINT16_MAX;
            vmess_body_ctx_t tx      = {0};
            twfRequire(vmessBodyInit(&tx, vector_key, vector_iv, security, 29, udp ? 2 : 1, true, kVmessCounterWrap) ==
                           kWCryptoOk,
                       "strict RX peer initialization failed");
            tx.counter = UINT16_MAX;
            uint8_t wire[256];
            size_t  first = 0, second = 0;
            twfRequire(
                vmessBodySeal(&tx, (const uint8_t *) "A", 1, false, wire, sizeof(wire), &first) == kWCryptoOk &&
                    vmessBodySeal(&tx, (const uint8_t *) "B", 1, false, wire + first, sizeof(wire) - first, &second) ==
                        kWCryptoOk,
                "strict RX boundary frames failed");
            sendBytes(&f, wire, first + second);
            twfRequire(
                ! lineIsAlive(f.line) && f.up_len == 1 && f.up[0] == 'A' && atomic_load(&ts->stats.rx_records) == 1 &&
                    atomic_load(&ts->stats.rx_application_bytes) == 1 && atomic_load(&ts->stats.strict_exhaustion) == 1,
                "strict RX lost final valid data or delivered reused nonce");
            vmessBodyDestroy(&tx);
            closeFixture(&f);
        }
}

static void finishCarrierDuringTerminal(est_fixture_t *f, line_t *line)
{
    const vmessserver_tstate_t *ts = tunnelGetState(f->node);
    if (! readResponseAtCounter(f, NULL, 0, ts->counter_policy == kVmessCounterStrict ? UINT16_MAX - 1 : 0))
        return;
    ++terminal_handoffs;
    tunnelHoldPressure(f->prev, line, false);
    tunnelReleaseInput(f->prev, line, false);
    tunnelCloseFrom(f->prev, line);
}

static void nestedFinishWithQueuedReply(est_fixture_t *f, line_t *line)
{
    discard line;
    f->on_down = finishCarrierDuringTerminal;
    line_t *service = tcpService(f);
    tunnelPrevDownstreamPayload(f->next, service, estBytes(service, "Y", 1));
    finishServiceDuringResponse(f);
}

static void serverTerminationReentry(void)
{
    for (unsigned strict = 0; strict < 2; ++strict)
        for (unsigned termination = 0; termination < 2; ++termination)
        {
            est_fixture_t f;
            setup(&f, 1000);
            vmessserver_tstate_t *ts = tunnelGetState(f.node);
            ts->send_termination     = termination;
            ts->counter_policy       = strict ? kVmessCounterStrict : kVmessCounterWrap;
            sendRequest(&f, false);
            vmessserver_lstate_t *ls = lineGetState(f.line, f.node);
            if (strict)
                ls->output_crypto.counter = UINT16_MAX - 1;
            terminal_handoffs = 0;
            est_backend_blocked = est_backend_ready = countNextPermission;
            f.on_down                            = nestedFinishWithQueuedReply;
            tunnelPrevDownstreamPayload(f.next, tcpService(&f), estBytes(f.line, "X", 1));
            settle(&f);
            checkServiceRetired(&f);
            twfRequire(! lineIsAlive(f.line) && terminal_handoffs == termination && f.up_finish_count == 0 &&
                           f.down_finish_count == ! termination && f.pause_count == 0,
                       "termination selection/reentrant final handoff reflected callback or leaked line");
            verifyResponseAtCounter(
                &f, (const uint8_t *) "XY", strict ? 1 : 2, termination, strict ? UINT16_MAX - 1 : 0);
            twfRequire(atomic_load(&ts->stats.strict_exhaustion) == strict &&
                           atomic_load(&ts->stats.reasons[kVmessServerReasonStrictExhaustion]) == strict,
                       "strict exhaustion reason lost during reentrant final handoff");
            closeFixture(&f);
        }
}

static void serverConfiguration(void)
{
    const char *const cases[] = {
        "{\"uuid\":\"waterwall\"}",
        ("{\"user-id\":\"waterwall\",\"uuids\":[\"ffffffff-ffff-ffff-ffff-ffffffffffff\"],"
         "\"clients\":[{\"uuid\":\"01010101-0101-0101-0101-010101010101\",\"username\":\"third\"}],"
         "\"encrypted-counter-policy\":\"strict\",\"allowed-security\":[\"none\"],\"send-termination\":false,"
         "\"packetaddr\":false,\"packetaddr-max-destinations\":1024,\"udp\":false,\"verbose\":true,"
         "\"fallback-intentional-delay-ms\":0,\"fallback-intentional-delay-jitter-ms\":2147483647}"),
        "{\"users\":[\"waterwall\",\"106b9dde-356b-5769-b2f6-7ea4193ec5f7\"]}",
        "{\"uuid\":\"waterwall\",\"uuids\":[\"other\"],\"users\":[{\"id\":\"106b9dde356b5769b2f67ea4193ec5f7\"}]}",
        "{\"users\":[{\"username\":\"first\",\"id\":\"waterwall\"},{}]}",
        "{\"uuid\":\"waterwall\",\"clients\":[]}",
        "{\"uuid\":\"waterwall\\u0000suffix\"}",
        "{\"uuid\":\"1234567890123456789012345678901\"}",
        "{\"uuid\":\"waterwall\",\"udp\":\"false\"}",
        "{\"uuid\":\"waterwall\",\"connect\":0}",
        "{\"uuid\":\"waterwall\",\"connect\":false,\"udp\":false}",
        "{\"uuid\":\"waterwall\",\"connect\":true,\"connect\":false}",
        "{\"uuid\":\"waterwall\",\"udp\":false,\"udp\":false}",
        "{\"uuid\":\"waterwall\",\"udp\\u0000suffix\":false}",
        "{\"uuid\":\"waterwall\",\"fallback-intentional-delay-ms\":1.5}",
        "{\"uuid\":\"waterwall\",\"fallback-intentional-delay-ms\":2147483648}",
        "{\"uuid\":\"waterwall\",\"fallback-intentional-delay-ms\":1,\"fallback-intentional-delay-ms\":2}",
        "{\"uuid\":\"waterwall\",\"fallback-intentional-delay-jitter-ms\":\"1\"}",
        "{\"uuid\":\"waterwall\",\"fallback-intentional-delay-jitter-ms\":-1}",
        "{\"uuid\":\"waterwall\",\"fallback-intentional-delay-ms\":0,\"fallback-intentional-delay-jitter-ms\":null}",
        ("{\"uuid\":\"waterwall\",\"fallback-intentional-delay-jitter-ms\":1,"
         "\"fallback-intentional-delay-jitter-ms\":1}"),
        "{\"uuid\":\"waterwall\",\"send-termination\":1}",
        "{\"uuid\":\"waterwall\",\"send-termination\":true,\"send-termination\":false}",
        "{\"uuid\":\"waterwall\",\"packetaddr\":null}",
        "{\"uuid\":\"waterwall\",\"verbose\":\"true\"}",
        "{\"uuid\":\"waterwall\",\"packetaddr-max-destinations\":1.0}",
        "{\"uuid\":\"waterwall\",\"packetaddr-max-destinations\":0}",
        "{\"uuid\":\"waterwall\",\"packetaddr-max-destinations\":1025}",
        "{\"uuid\":\"waterwall\",\"encrypted-counter-policy\":\"wrap\\u0000strict\"}",
        "{\"uuid\":\"waterwall\",\"encrypted-counter-policy\":\"unknown\"}",
        "{\"uuid\":\"waterwall\",\"allowed-security\":[]}",
        "{\"uuid\":\"waterwall\",\"allowed-security\":[\"auto\"]}",
        "{\"uuid\":\"waterwall\",\"allowed-security\":[\"zero\",\"zero\"]}",
        "{\"uuid\":\"waterwall\",\"allowed-security\":[\"none\\u0000zero\"]}",
        "{\"uuid\":\"waterwall\",\"allowed-security\":[\"zero\"],\"connect\":false}",
        "{\"uuid\":\"waterwall\",\"id\":\"other\"}",
    };
    est_fixture_t f;
    setup(&f, 1000);
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        node_t node             = nodeVmessServerGet();
        node.next               = stringDuplicate("out");
        node.node_settings_json = cJSON_Parse(cases[i]);
        twfRequire(node.node_settings_json != NULL, "configuration fixture JSON");
        tunnel_t *t = vmessserverTunnelCreate(&node);
        twfRequire((t != NULL) == (i < 2), cases[i]);
        if (t != NULL)
        {
            twfRequire(t->required_input_upstream == (i == 0 ? VMESS_MAX_BODY_WIRE_SIZE : UINT16_MAX),
                       "wire gather requirement mismatched allowed body modes");
            vmessserver_tstate_t *ts = tunnelGetState(t);
            twfRequire(ts->counter_policy == (i == 0 ? kVmessCounterWrap : kVmessCounterStrict) &&
                           ts->send_termination == (i == 0) && ts->packetaddr == (i == 0),
                       "server effective defaults");
            twfRequire(ts->allow_connect && ts->allow_udp == (i == 0) && ts->verbose == (i != 0) &&
                           ts->fallback_replay_config.delay_ms == (i == 0 ? 7U : 0U) &&
                           ts->fallback_replay_config.jitter_ms == (i == 0 ? 1U : INT_MAX),
                       "server command, verbosity and fallback options");
            if (i == 1)
                twfRequire(ts->user_count == 3 && ts->users[0].uuid[0] == 0x10 && ts->users[1].uuid[0] == 0xff &&
                               ts->users[2].uuid[0] == 0x01 && ts->users[2].username != NULL &&
                               strcmp(ts->users[2].username, "third") == 0,
                           "local user order or username changed");
            vmessserverTunnelDestroy(t, wwLifecycleStartupRollback());
        }
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.next);
        memoryFree(node.type);
    }
    closeFixture(&f);
}

static void serverStats(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    twfRequire(vmessserverRegisterApi(f.node), "server API registration");
    const node_api_operation_t *op = nodeApiFind(f.node, "stats");
    twfRequire(op != NULL && op->read_only && op->execution == kNodeApiCallingWorker, "stats descriptor");
    node_api_call_context_t context = {.operation                = "stats",
                                       .deadline_ms              = nodeApiNowMs() + 10000,
                                       .max_response_body_size   = 4096,
                                       .working_memory_allowance = 16384};
    vmessserver_tstate_t   *ts      = tunnelGetState(f.node);
    atomicStoreU64Relaxed(&ts->stats.tx_wire_bytes, UINT64_MAX);
    api_result_t result = op->handler(f.node, estBytes(f.line, "{}", 2), &context);
    twfRequire(result.result_code == kApiResultOk && result.buffer != NULL, "registered server stats");
    char   text[4096];
    size_t size = sbufGetLength(result.buffer);
    twfRequire(size < sizeof(text), "stats result size");
    memoryCopy(text, sbufGetRawPtr(result.buffer), size);
    text[size]  = '\0';
    cJSON *body = cJSON_Parse(text);
    twfRequire(body != NULL && strcmp(cJSON_GetObjectItemCaseSensitive(body, "tx_wire_bytes")->valuestring,
                                      "18446744073709551615") == 0,
               "server stats uint64 precision");
    cJSON_Delete(body);
    lineReuseBuffer(f.line, result.buffer);
    const char *const bad[] = {"null", "[]", "{\"uuid\":\"secret\"}", "{} trailing", "{\"x\":1,\"x\":2}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        result = op->handler(f.node, estBytes(f.line, bad[i], strlen(bad[i])), &context);
        twfRequire(result.result_code == kApiResultError, "stats accepted nonempty body");
        if (result.buffer != NULL)
            lineReuseBuffer(f.line, result.buffer);
    }
    context.max_response_body_size = 1;
    result                         = op->handler(f.node, estBytes(f.line, "{}", 2), &context);
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL, "stats output allowance ignored");
    context.max_response_body_size   = 4096;
    context.working_memory_allowance = 4608;
    result                           = op->handler(f.node, estBytes(f.line, "{}", 2), &context);
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL, "stats storage allowance ignored");
    context.working_memory_allowance = 16384;
    context.deadline_ms              = nodeApiNowMs();
    result                           = op->handler(f.node, estBytes(f.line, "{}", 2), &context);
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL, "stats deadline ignored");
    closeFixture(&f);
}

typedef struct stats_publisher_s
{
    vmessserver_stats_t *stats;
    vmess_replay_t      *replay;
    pthread_barrier_t    barrier;
} stats_publisher_t;

enum
{
    kStatsSampleRounds         = 64,
    kStatsPublicationsPerRound = 32
};

static void statsBarrier(stats_publisher_t *publisher)
{
    int result = pthread_barrier_wait(&publisher->barrier);
    twfRequire(result == 0 || result == PTHREAD_BARRIER_SERIAL_THREAD, "stats sampling barrier failed");
}

static void *publishConcurrentStats(void *context)
{
    stats_publisher_t *publisher = context;
    for (unsigned round = 0; round < kStatsSampleRounds; ++round)
    {
        statsBarrier(publisher);
        for (unsigned index = 0; index < kStatsPublicationsPerRound; ++index)
        {
            unsigned ordinal  = round * kStatsPublicationsPerRound + index;
            uint8_t  auth[16] = {(uint8_t) ordinal, (uint8_t) (ordinal >> 8)};
            uint8_t  key[16]  = {(uint8_t) ordinal, (uint8_t) (ordinal >> 8)};
            /* This unregistered thread touches published atomics and the
             * independently locked replay API, never a live line/map/pool. */
            atomic_fetch_add(&publisher->stats->tx_records, 1);
            atomic_fetch_add(&publisher->stats->rx_application_bytes, 2);
            discard vmessReplayAdmit(
                publisher->replay, auth, vector_uuid, key, vector_iv, 1700000000, 1700000000, 1000);
        }
        statsBarrier(publisher);
    }
    return NULL;
}

static cJSON *statsResponseJson(est_fixture_t *f, api_result_t result)
{
    twfRequire(result.buffer != NULL && sbufGetLength(result.buffer) < 4096, "stats sampling returned no bounded body");
    char   text[4096];
    size_t length = sbufGetLength(result.buffer);
    memoryCopy(text, sbufGetRawPtr(result.buffer), length);
    text[length] = '\0';
    twfRequire(strstr(text, "vmess-fixture") == NULL && strstr(text, "00010203-0405") == NULL,
               "stats leaked account credentials");
    cJSON *json = cJSON_Parse(text);
    twfRequire(json != NULL, "stats sampling returned malformed JSON");
    lineReuseBuffer(f->line, result.buffer);
    return json;
}

static void serverConcurrentStats(void)
{
    est_fixture_t f;
    setup(&f, 1000);
    twfRequire(vmessserverRegisterApi(f.node), "concurrent stats API registration failed");
    const node_api_operation_t *operation = nodeApiFind(f.node, "stats");
    twfRequire(operation != NULL, "concurrent stats registration missing");
    node_api_call_context_t context   = {.operation                = "stats",
                                         .deadline_ms              = nodeApiNowMs() + 10000,
                                         .max_response_body_size   = 4096,
                                         .working_memory_allowance = 16384};
    vmessserver_tstate_t   *ts        = tunnelGetState(f.node);
    stats_publisher_t       publisher = {.stats = &ts->stats, .replay = ts->replay};
    twfRequire(pthread_barrier_init(&publisher.barrier, NULL, 2) == 0, "stats publisher barrier initialization failed");
    pthread_t thread;
    twfRequire(pthread_create(&thread, NULL, publishConcurrentStats, &publisher) == 0,
               "stats publisher creation failed");
    uint64_t previous = 0;
    for (unsigned round = 0; round < kStatsSampleRounds; ++round)
    {
        statsBarrier(&publisher);
        api_result_t result = operation->handler(f.node, estBytes(f.line, "{}", 2), &context);
        cJSON       *json   = statsResponseJson(&f, result);
        if (result.result_code == kApiResultOk)
        {
            const cJSON *field = cJSON_GetObjectItemCaseSensitive(json, "tx_records");
            uint64_t     value = 0;
            twfRequire(cJSON_IsString(field) && jsonParseUint64String(field->valuestring, &value) &&
                           value >= previous && value <= (uint64_t) (round + 1) * kStatsPublicationsPerRound,
                       "concurrent stats published torn/backward/out-of-bound counter");
            previous = value;
        }
        else
        {
            const cJSON *error = cJSON_GetObjectItemCaseSensitive(json, "error");
            twfRequire(cJSON_IsString(error) && strcmp(error->valuestring, "busy") == 0,
                       "contended replay snapshot did not return bounded busy response");
        }
        cJSON_Delete(json);
        statsBarrier(&publisher);
    }
    twfRequire(pthread_join(thread, NULL) == 0 && pthread_barrier_destroy(&publisher.barrier) == 0,
               "stats publisher did not settle");
    api_result_t result = operation->handler(f.node, estBytes(f.line, "{}", 2), &context);
    twfRequire(result.result_code == kApiResultOk, "stats snapshot stayed busy after publisher joined");
    cJSON       *json    = statsResponseJson(&f, result);
    uint64_t     records = 0, bytes = 0;
    const cJSON *record_field = cJSON_GetObjectItemCaseSensitive(json, "tx_records");
    const cJSON *bytes_field  = cJSON_GetObjectItemCaseSensitive(json, "rx_application_bytes");
    twfRequire(cJSON_IsString(record_field) && cJSON_IsString(bytes_field) &&
                   jsonParseUint64String(record_field->valuestring, &records) &&
                   jsonParseUint64String(bytes_field->valuestring, &bytes) &&
                   records == kStatsSampleRounds * kStatsPublicationsPerRound && bytes == 2 * records,
               "final stats snapshot lost atomic publications");
    cJSON_Delete(json);
    char oversized[65];
    memset(oversized, ' ', sizeof(oversized));
    oversized[0] = '{';
    oversized[1] = '}';
    result       = operation->handler(f.node, estBytes(f.line, oversized, sizeof(oversized)), &context);
    twfRequire(result.result_code == kApiResultError, "stats accepted over-budget empty JSON input");
    if (result.buffer != NULL)
        lineReuseBuffer(f.line, result.buffer);
    nodeApiUnregister(f.node);
    twfRequire(nodeApiFind(f.node, "stats") == NULL, "stats descriptor survives unregister");
    closeFixture(&f);
}

int main(void)
{
    initWLibc();
    logger_t *logger = loggerCreate();
    twfRequire(logger != NULL, "logger creation failed");
    loggerSetLevel(logger, LOG_LEVEL_ERROR);
    setNetworkLogger(logger);
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "fast random initialization failed");
    frandInit();
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    TEST_RUN_CASE(queuedServiceInit);
    TEST_RUN_CASE(packetaddrPendingInitAtWorkerDrain);
    TEST_RUN_CASE(packetaddrTerminalFlushDuringDrain);
    TEST_RUN_CASE(recordBurstAcrossTurns);
    TEST_RUN_CASE(packetaddrDeniedBeforeTable);
    TEST_RUN_CASE(packetaddrReplayBeforeTable);
    TEST_RUN_CASE(packetaddrSourceDrainsBackends);
    TEST_RUN_CASE(serverConfiguration);
    testProxyServerTopology(nodeVmessServerGet(), vmessserverTunnelDescribe);
    TEST_RUN_CASE(serverStats);
    TEST_RUN_CASE(serverConcurrentStats);
    TEST_RUN_CASE(coalescedInputAtByteLimit);
    TEST_RUN_CASE(partialInputAccounting);
    TEST_RUN_CASE(recordTailAtCapacity);
    TEST_RUN_CASE(finishAtRetainedCapacity);
    TEST_RUN_CASE(inputAdmissionLimits);
    TEST_RUN_CASE(serverCounterWrap);
    TEST_RUN_CASE(deniedSecurityAndTermination);
    TEST_RUN_CASE(packetaddrBackends);
    TEST_RUN_CASE(packetaddrParentFinish);
    TEST_RUN_CASE(packetaddrFailedInit);
    TEST_RUN_CASE(nativeUdpPermission);
    TEST_RUN_CASE(nativeReplacement);
    TEST_RUN_CASE(packetaddrPermissionReentry);
    TEST_RUN_CASE(packetaddrPermissionWhileWriting);
    TEST_RUN_CASE(packetaddrReplyWatermarks);
    TEST_RUN_CASE(packetaddrBackendFinishesWithParkedReply);
    TEST_RUN_CASE(packetaddrCloseWithParkedReply);
    TEST_RUN_CASE(packetaddrRequestedQuiesceAllowsResume);
    TEST_RUN_CASE(packetaddrStoppedSourceSettlesFinalPayload);
    TEST_RUN_CASE(packetaddrDrainReentry);
    TEST_RUN_CASE(packetaddrQueuedReplyOwnership);
    TEST_RUN_CASE(serverStrictReceive);
    TEST_RUN_CASE(serverTerminationReentry);
    TEST_RUN_CASE(splitParser);
    TEST_RUN_CASE(reentrantInitAndResponse);
    TEST_RUN_CASE(closeDuringResponseDelivery);
    TEST_RUN_CASE(finishDrainsAcceptedReplies);
    TEST_RUN_CASE(tcpServiceContextAndSettlement);
    TEST_RUN_CASE(branchStartupPause);
    TEST_RUN_CASE(yieldedServicePressure);
    TEST_RUN_CASE(parkedUploadDuringWireClose);
    TEST_RUN_CASE(parkedUploadWithResponseSuffix);
    TEST_RUN_CASE(tcpServiceStartupAndWireReentry);
    TEST_RUN_CASE(serviceFinishDuringPartialResponse);
    TEST_RUN_CASE(uploadDuringResponseRetry);
    TEST_RUN_CASE(cancelWireResponse);
    TEST_RUN_CASE(authenticationMessageRefusal);
    TEST_RUN_CASE(authenticationDeadlineAndCancellation);
    TEST_RUN_CASE(authenticationShutdown);
    TEST_RUN_CASE(authenticationRefreshAfterMiss);
    TEST_RUN_CASE(authenticationRefreshWithTightCache);
    TEST_RUN_CASE(authenticationCacheRetry);
    TEST_RUN_CASE(fallbackSourceFinish);
    TEST_RUN_CASE(udpBackendRecreation);
    TEST_RUN_CASE(udpDomainRecreation);
    TEST_RUN_CASE(queuedResponseLimit);
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    networkloggerDestroy();
    return 0;
}
