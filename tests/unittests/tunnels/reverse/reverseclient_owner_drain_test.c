/*
 * Covers: reverseclient owner drain; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testConnectingPairDrain, testActivePairDrain, testSpliceActivation, testStartupPause,
 * testActivationBeforeEst, testReentrantInitClose, testFinishBeforeDrainDoesNotDuplicateClose,
 * testDueSpareSurvivesQuiesce, startup Pause, bounded opening, recovery, settings and stop races
 * CTest: waterwall.reverseclient_owner_drain_unit
 */
#include "Bridge/peer.h"
#include "ReverseClient/structure.h"
#include "fixtures/managed_lines.h"
#include "fixtures/splice_inventory.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#if WW_HAVE_SPLICE
#include "fixtures/failure/buffer_disposal_probe.h"
#endif
#include "application_shutdown.h"
#include "global_state.h"
#include "splice_buffer.h"
#include "tunnel_dispatch.h"
#include "wloop_internal.h"
#include "worker_messages.h"

typedef enum endpoint_behavior_e
{
    kEndpointLeaveConnecting = 0,
    kEndpointEstablish,
    kEndpointCloseDuringInit,
    kEndpointRefuse,
    kEndpointRefuseAfterHandshake,
    kEndpointPauseDuringInit
} endpoint_behavior_e;

typedef struct reverseclient_fixture_s
{
    tunnel_t           *prev;
    tunnel_t           *reverse;
    tunnel_t           *next;
    tunnel_chain_t     *chain;
    tunnel_t           *reverse_bridge, *service_bridge;
    bool                tracking_refill;
    line_t             *replacement;
    unsigned            replacement_finishes;
    wloop_t            *saved_loop;
    line_t             *upstream_line;
    line_t             *downstream_line;
    endpoint_behavior_e behavior;
    bool                close_downstream_init;
    sbuf_t             *expected_payload;
    bool                expected_splice;
    uint32_t            expected_prefix;
    unsigned int        payload_count;
    unsigned int        upstream_init_count;
    unsigned int        downstream_init_count;
    unsigned int        upstream_finish_count;
    unsigned int        downstream_finish_count;
    unsigned int        handshake_count;
    unsigned int        upstream_pause_count;
    unsigned int        upstream_resume_count;
    unsigned int        downstream_pause_count;
    unsigned int        downstream_resume_count;
    bool                downstream_init_returned;
    void (*during_downstream_init)(line_t *line);
    void (*on_downstream_pause)(line_t *line);
    bool                nested_during_init;
    bool                nested_overflow;
    bool                capture_application;
    bool                delayed_pause;
    uint32_t            nested_count;
    uint32_t            nested_size;
    uint32_t            delivered_buffers;
    uint32_t            delivered_bytes;
    uint8_t             application[128];
    uint32_t            application_length;
    line_t             *startup_lines[2];
    unsigned int        startup_finishes[2];
    atomic_bool         startup_ready[2];
    atomic_bool         other_worker_drained;
} reverseclient_fixture_t;

static reverseclient_fixture_t *g_fixture;

#ifdef WW_REVERSECLIENT_QUEUE_LINK_WRAP
static _Thread_local wloop_t     *refuse_next_wake;
static _Thread_local wloop_t     *capture_next_wake;
static _Thread_local wloop_t     *close_admission_on_loop;
static _Thread_local wevent_cb    captured_wake_cb;

static void closeDuringWorkerWake(wevent_t *event)
{
    wloop_t *loop = weventGetLoop(event);
    require(wloopRequestQuiesce(loop), "failed to request stop during worker delivery");
    captured_wake_cb(event);
    require(! wloopIsQuiescing(loop), "stop request revoked the admitted worker turn");
}

bool __real_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event)
{
    if (refuse_next_wake != NULL && loop == refuse_next_wake)
    {
        refuse_next_wake = NULL;
        return false;
    }
    if (capture_next_wake != NULL && loop == capture_next_wake)
    {
        capture_next_wake = NULL;
        captured_wake_cb  = event->cb;
        wevent_t captured = *event;
        captured.cb       = closeDuringWorkerWake;
        return __real_wloopPostEvent(loop, &captured);
    }
    return __real_wloopPostEvent(loop, event);
}

worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3)
{
    wloop_t *loop = getWorkerLoop(wid);
    if (close_admission_on_loop != NULL && loop == close_admission_on_loop)
    {
        close_admission_on_loop = NULL;
        workerMessagesCloseAdmission(getWorker(wid));
        discard wloopRequestQuiesce(loop);
    }
    return __real_sendWorkerMessageForceQueueWithCleanup(wid, callback, cleanup, arg1, arg2, arg3);
}

#endif

static const ww_lifecycle_context_t *shutdownContext(void)
{
    return wwLifecycleProcessShutdown();
}

static void nextInit(tunnel_t *next, line_t *line)
{
    discard                  next;
    reverseclient_fixture_t *fixture = g_fixture;
    if (fixture->tracking_refill)
    {
        require(fixture->replacement == NULL, "activation opened more than one replacement");
        fixture->replacement = line;
        return;
    }
    fixture->upstream_line           = line;
    fixture->upstream_init_count++;

    if (fixture->behavior == kEndpointEstablish)
    {
        tunnelPrevDownStreamEst(fixture->next, line);
    }
    else if (fixture->behavior == kEndpointRefuse)
    {
        tunnelCloseFrom(fixture->next, line, NULL);
    }
    else if (fixture->behavior == kEndpointPauseDuringInit)
    {
        tunnelPrevDownStreamPause(fixture->next, line);
        tunnelPrevDownStreamResume(fixture->next, line);
        require(fixture->handshake_count == 0, "Resume inside Init sent a premature handshake");
        tunnelPrevDownStreamPause(fixture->next, line);
    }
    else if (fixture->behavior == kEndpointCloseDuringInit)
    {
        discard wloopCloseNormalAdmission(getWorkerLoop(lineGetWID(line)));
        tunnelCloseFrom(fixture->next, line, NULL);
    }
}

static void checkPayload(line_t *line, sbuf_t *buf)
{
    if (g_fixture->expected_payload != NULL)
    {
        require(buf == g_fixture->expected_payload, "ReverseClient replaced the application buffer");
        require(sbufIsSplice(buf) == g_fixture->expected_splice &&
                    sbufGetResidentPrefixLength(buf) == g_fixture->expected_prefix,
                "ReverseClient changed payload representation");
        char bytes[7];
        sbufReadRangeToMemory(buf, bytes, sizeof(bytes));
        require(memcmp(bytes, "prebody", sizeof(bytes)) == 0, "ReverseClient changed application bytes");
        g_fixture->expected_payload = NULL;
        ++g_fixture->payload_count;
    }
    else
    {
        require(! sbufIsSplice(buf) && sbufGetLength(buf) == 1 && sbufReadUI8(buf) == 0x5A,
                "ReverseClient handshake must remain ordinary");
        buffer_pool_t    *pool = lineGetBufferPool(line);
        buffer_pool_fit_t fit;
        require(bufferpoolQueryBestFit(pool, 1, bufferpoolGetLargeBufferPadding(pool), &fit) &&
                    sbufGetAllocationCharge(buf) == fit.allocation_charge,
                "handshake missed the smallest suitable buffer tier");
        ++g_fixture->handshake_count;
    }
    lineReuseBuffer(line, buf);
}

static void nextPayload(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    discard next;
    if (line == g_fixture->replacement)
    {
        require(sbufGetLength(buf) == 1 && sbufReadUI8(buf) == 0x5A, "replacement sent application bytes");
        lineReuseBuffer(line, buf);
        return;
    }
    require(line == g_fixture->upstream_line, "upstream payload used the wrong paired line");
    checkPayload(line, buf);
    if (g_fixture->behavior == kEndpointRefuseAfterHandshake)
        tunnelCloseFrom(next, line, NULL);
}

static void nextFinish(tunnel_t *next, line_t *line)
{
    if (line == g_fixture->replacement)
    {
        require(next == g_fixture->next && ++g_fixture->replacement_finishes == 1, "replacement Finish repeated");
        return;
    }
    require(next == g_fixture->next && line == g_fixture->upstream_line, "Finish used the wrong reverse line");
    const reverseclient_lstate_t *ls = lineGetState(line, g_fixture->reverse);
    require(ls->pair == NULL, "reverse line remained associated during Finish");
    g_fixture->upstream_finish_count++;
}

static void nextPause(tunnel_t *next, line_t *line)
{
    require(next == g_fixture->next && line == g_fixture->upstream_line, "Pause used the wrong reverse line");
    ++g_fixture->upstream_pause_count;
}

static void nextResume(tunnel_t *next, line_t *line)
{
    require(next == g_fixture->next && line == g_fixture->upstream_line, "Resume used the wrong reverse line");
    ++g_fixture->upstream_resume_count;
}

static void prevInit(tunnel_t *prev, line_t *line)
{
    discard prev;
    g_fixture->downstream_line = line;
    g_fixture->downstream_init_count++;
    if (g_fixture->close_downstream_init)
    {
        discard wloopCloseNormalAdmission(getWorkerLoop(lineGetWID(line)));
        tunnelCloseFrom(g_fixture->prev, line, NULL);
    }
    else if (g_fixture->nested_count != 0)
    {
        line_t *upstream = g_fixture->upstream_line;
        lineRef(upstream);
        for (uint32_t i = 0; i < g_fixture->nested_count && lineIsAlive(upstream); ++i)
        {
            sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), g_fixture->nested_size, 32);
            memorySet(sbufGetMutablePtr(buf), 'x', g_fixture->nested_size);
            sbufSetLength(buf, g_fixture->nested_size);
            tunnelPrevDownStreamPayload(g_fixture->next, upstream, buf);
        }
        lineUnref(upstream);
    }
    else if (g_fixture->nested_during_init)
    {
        uint32_t size = g_fixture->nested_overflow ? 2U * 1024U * 1024U : 4U;
        sbuf_t  *buf  = bufferpoolGetBestFit(lineGetBufferPool(line), size, 32);
        memorySet(sbufGetMutablePtr(buf), 'x', size);
        if (! g_fixture->nested_overflow)
            sbufWrite(buf, "tail", 4);
        sbufSetLength(buf, size);
        tunnelPrevDownStreamPayload(g_fixture->next, g_fixture->upstream_line, buf);
    }
    if (g_fixture->during_downstream_init)
        g_fixture->during_downstream_init(line);
    g_fixture->downstream_init_returned = true;
}

static void prevPayload(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    discard prev;
    require(line == g_fixture->downstream_line, "downstream payload used the wrong paired line");
    ++g_fixture->delivered_buffers;
    g_fixture->delivered_bytes += sbufGetLength(buf);
    if (g_fixture->capture_application)
    {
        const uint32_t length = sbufGetLength(buf);
        require(g_fixture->application_length + length <= sizeof(g_fixture->application),
                "application capture overflow");
        sbufReadRangeToMemory(buf, g_fixture->application + g_fixture->application_length, length);
        g_fixture->application_length += length;
        lineReuseBuffer(line, buf);
        if (g_fixture->delayed_pause)
        {
            g_fixture->delayed_pause = false;
            for (unsigned i = 0; i < 80; ++i)
                tunnelPrevDownStreamEst(prev, line);
            tunnelPrevDownStreamPause(prev, line);
        }
    }
    else if (g_fixture->expected_payload != NULL)
        checkPayload(line, buf);
    else
        lineReuseBuffer(line, buf);
}

static void prevFinish(tunnel_t *prev, line_t *line)
{
    require(prev == g_fixture->prev && line == g_fixture->downstream_line, "Finish used the wrong destination line");
    const reverseclient_lstate_t *ls = lineGetState(line, g_fixture->reverse);
    require(ls->pair == NULL, "destination line remained associated during Finish");
    g_fixture->downstream_finish_count++;
}

static void prevPause(tunnel_t *prev, line_t *line)
{
    require(prev == g_fixture->prev && line == g_fixture->downstream_line, "Pause used the wrong destination line");
    ++g_fixture->downstream_pause_count;
    if (g_fixture->on_downstream_pause)
        g_fixture->on_downstream_pause(line);
}

static void prevResume(tunnel_t *prev, line_t *line)
{
    require(prev == g_fixture->prev && line == g_fixture->downstream_line, "Resume used the wrong destination line");
    ++g_fixture->downstream_resume_count;
}

static void fixtureSetup(reverseclient_fixture_t *fixture, endpoint_behavior_e behavior)
{
    memoryZero(fixture, sizeof(*fixture));
    fixture->behavior = behavior;
    fixture->expected_prefix = 7;
    g_fixture         = fixture;

    /* Each scenario closes a different loop's monotonic admission. Keep the
     * runtime's worker, pools, and message queue, and restore its loop after
     * draining the fixture. Worker 1 keeps its own running runtime loop. */
    worker_t *worker = getWorker(0);
    wloop_t  *loop   = wloopCreate(0, worker->buffer_pool, worker->wid);
    require(loop != NULL && wloopPrepareWakeup(loop), "failed to prepare ReverseClient's fixture loop");
    atomicStoreExplicit(&loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    mutexLock(&worker->control_mutex);
    fixture->saved_loop      = worker->loop;
    worker->loop             = loop;
    GSTATE.shortcut_loops[0] = loop;
    mutexUnlock(&worker->control_mutex);

    fixture->prev    = tunnelCreate(NULL, 0, 0);
    fixture->reverse =
        tunnelCreate(NULL,
                     sizeof(reverseclient_tstate_t) + getWorkersCount() * sizeof(reverseclient_worker_state_t),
                     sizeof(reverseclient_lstate_t));
    fixture->next = tunnelCreate(NULL, 0, 0);
    require(fixture->prev != NULL && fixture->reverse != NULL && fixture->next != NULL,
            "failed to create ReverseClient owner fixture tunnels");

    fixture->next->fnInitU       = nextInit;
    fixture->next->fnPayloadU    = nextPayload;
    fixture->next->fnFinU        = nextFinish;
    fixture->next->fnPauseU      = nextPause;
    fixture->next->fnResumeU     = nextResume;
    fixture->prev->fnInitU       = prevInit;
    fixture->prev->fnPayloadU    = prevPayload;
    fixture->prev->fnFinU        = prevFinish;
    fixture->prev->fnPauseU      = prevPause;
    fixture->prev->fnResumeU     = prevResume;
    fixture->reverse->fnFinD     = reverseclientTunnelDownStreamFinish;
    fixture->reverse->fnPayloadD = reverseclientTunnelDownStreamPayload;
    fixture->reverse->fnEstD     = reverseclientTunnelDownStreamEst;
    fixture->reverse->fnPauseD   = reverseclientTunnelDownStreamPause;
    fixture->reverse->fnResumeD  = reverseclientTunnelDownStreamResume;

    static node_t bridge_node = {.type = (char *) "Bridge"};
    fixture->reverse_bridge   = tunnelCreate(&bridge_node, sizeof(bridge_tstate_t), 0);
    fixture->service_bridge   = tunnelCreate(&bridge_node, sizeof(bridge_tstate_t), 0);
    require(fixture->reverse_bridge != NULL && fixture->service_bridge != NULL,
            "failed to create paired Bridge endpoints");
    ((bridge_tstate_t *) tunnelGetState(fixture->reverse_bridge))->pair_tun = fixture->service_bridge;
    ((bridge_tstate_t *) tunnelGetState(fixture->service_bridge))->pair_tun = fixture->reverse_bridge;
    tunnelBind(fixture->reverse_bridge, fixture->reverse);
    tunnelBind(fixture->reverse, fixture->next);
    tunnelBind(fixture->service_bridge, fixture->prev);
    tunnel_t *path[] = {
        fixture->reverse_bridge, fixture->reverse, fixture->next, fixture->service_bridge, fixture->prev};
    fixture->chain             = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, getWorkersCount());
    reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    reverseclientTunnelOnPrepair(fixture->reverse);
    require(ts->destination_entry == fixture->service_bridge, "client selected the wrong destination branch");
    atomic_init(&ts->active_pairs, 0);
    ts->minimum_unused      = 1;
    ts->unused_timeout_ms   = kReverseClientDefaultUnusedTimeoutMs;
    ts->handshake_length    = 1;
    ts->handshake_bytes     = memoryAllocate(1);
    ts->handshake_bytes[0]  = 0x5A;
}

// A real owner turn can also open the replacement reserved by activation.
// Observe that spare separately without changing the original leg's identity.
static void settleActivation(reverseclient_fixture_t *fixture)
{
    fixture->tracking_refill = true;
    for (unsigned i = 0; i < 128; ++i)
    {
        const int callbacks = wloopProcessEvents(getWorkerLoop(0), 0);
        require(callbacks >= 0, "activation wake failed");
        if (callbacks == 0)
            return;
    }
    require(false, "activation replay did not settle");
}

static size_t activeFixtureCount(reverseclient_fixture_t *fixture)
{
    return reverseclientOwnedPairCount(fixture->reverse, 0) - (fixture->replacement != NULL);
}

static void createFirstPair(reverseclient_fixture_t *fixture)
{
    reverseclientRefill(fixture->reverse, 0);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(fixture->upstream_init_count == 1, "ReverseClient did not publish the first pair");
}

static reverseclient_pair_t *currentPair(reverseclient_fixture_t *fixture)
{
    reverseclient_lstate_t *ls = lineGetState(fixture->upstream_line, fixture->reverse);
    require(ls->pair != NULL, "ReverseClient pair state was not initialized");
    return ls->pair;
}

static void expirePair(reverseclient_fixture_t *fixture)
{
    const reverseclient_tstate_t *ts        = tunnelGetState(fixture->reverse);
    local_idle_table_t           *deadlines = ts->workers[0].spare_deadlines;
    localidletableTestSetNowMS(deadlines, localidletableTestGetDeadline(currentPair(fixture)->idle_handle));
    localidletableTestRunExpiry(deadlines);
    require(localidletableGetItemCount(deadlines) == 0, "expired spare remained in the worker's deadline table");
}

static void quiesceFixture(reverseclient_fixture_t *fixture)
{
    workerMessagesCloseAdmission(getWorker(0));
    discard wloopCloseNormalAdmission(getWorkerLoop(0));
    wloopBeginQuiesce(getWorkerLoop(0));
    reverseclientTunnelOnWorkerQuiesce(fixture->reverse, 0, shutdownContext());
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    require(ts->workers[0].retry_timer == NULL, "retry timer survived worker quiescence");
    workerMessagesCleanupPending(getWorker(0));
}

static void drainFixture(reverseclient_fixture_t *fixture)
{
    reverseclientTunnelOnWorkerStop(fixture->reverse, 0, shutdownContext());
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    require(ts->workers[0].spare_deadlines == NULL && reverseclientOwnedPairCount(fixture->reverse, 0) == 0,
            "ReverseClient worker drain retained a deadline table or owned pair");
    require(masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == 0,
            "ReverseClient worker drain retained an owned line");
}

static void quiesceAndDrain(reverseclient_fixture_t *fixture)
{
    quiesceFixture(fixture);
    drainFixture(fixture);
}

static void fixtureTeardown(reverseclient_fixture_t *fixture)
{
    reverseclientTunnelOnStop(fixture->reverse, shutdownContext());
    require(fixture->replacement_finishes == (fixture->replacement != NULL), "replacement did not retire on Stop");
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->reverse_bridge);
    tunnelDestroy(fixture->service_bridge);
    reverseclientTunnelDestroy(fixture->reverse, shutdownContext());
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->next);
    g_fixture = NULL;

    worker_t *worker = getWorker(0);
    workerMessagesCloseAdmission(worker);
    mutexLock(&worker->control_mutex);
    wloop_t *loop            = worker->loop;
    worker->loop             = fixture->saved_loop;
    GSTATE.shortcut_loops[0] = fixture->saved_loop;
    mutexUnlock(&worker->control_mutex);
    wloopDestroy(&loop);
    if (workerGetLifecycle(worker) == kWorkerLifecycleInitialized)
        require(workerMessagesOpenAdmission(worker), "failed to restore admission for the runtime's original loop");
}

static void testSettings(void)
{
    const char *invalid[] = {"{\"minimum-unused\":0}",
                             "{\"minimum-unused\":-1}",
                             "{\"minimum-unused\":1.5}",
                             "{\"minimum-unused\":\"4\"}",
                             "{\"minimum-unused\":true}",
                             "{\"minimum-unused\":2147483648}",
                             "{\"unused-timeout-ms\":0}",
                             "{\"unused-timeout-ms\":null}",
                             "{\"unused-timeout-ms\":1.5}",
                             "{\"unused-timeout-ms\":2147483648}"};
    node_t      node      = {0};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node.node_settings_json = cJSON_Parse(invalid[i]);
        require(node.node_settings_json != NULL && reverseclientTunnelCreate(&node) == NULL,
                "invalid ReverseClient settings were silently accepted");
        cJSON_Delete(node.node_settings_json);
    }

    node.node_settings_json = NULL;
    tunnel_t *t             = reverseclientTunnelCreate(&node);
    require(t != NULL, "missing settings did not select ReverseClient defaults");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    t->onPrepare(t);
    require(! wwStartupSucceeded(wwStartupContextEnd(&startup)), "ReverseClient admitted a missing destination Bridge");
    const reverseclient_tstate_t *ts = tunnelGetState(t);
    require(ts->minimum_unused == 4 && ts->unused_timeout_ms == 30000,
            "spare target depends on worker count or has the wrong default deadline");
    reverseclientTunnelDestroy(t, shutdownContext());

    node.node_settings_json = cJSON_Parse("{\"minimum-unused\":12,\"unused-timeout-ms\":2147483647}");
    t                       = reverseclientTunnelCreate(&node);
    require(t != NULL, "valid spare settings refused");
    ts = tunnelGetState(t);
    require(ts->minimum_unused == 12 && ts->unused_timeout_ms == INT32_MAX, "explicit spare settings lost");
    reverseclientTunnelDestroy(t, shutdownContext());
    cJSON_Delete(node.node_settings_json);
}

static void finishWindowPair(tunnel_t *next, line_t *line)
{
    require(next == g_fixture->next &&
                ((reverseclient_lstate_t *) lineGetState(line, g_fixture->reverse))->pair == NULL,
            "opening window drain kept a callback association");
    ++g_fixture->upstream_finish_count;
}

static void testOpeningWindow(bool report_est)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, report_est ? kEndpointEstablish : kEndpointLeaveConnecting);
    fixture.next->fnFinU                = finishWindowPair;
    reverseclient_tstate_t       *ts    = tunnelGetState(fixture.reverse);
    reverseclient_worker_state_t *state = &ts->workers[0];
    ts->minimum_unused                  = 7;
    state->spare_deadlines              = localIdleTableCreate(getWorkerLoop(0));
    localidletableTestSetNowMS(state->spare_deadlines, 1000);
    reverseclientRefill(fixture.reverse, 0);
    reverseclientRefill(fixture.reverse, 0);
    require(state->connecting_count == 4, "refill duplicated or exceeded its bounded window");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    if (report_est)
    {
        // An immediate Est queues behind the batch. The remaining
        // reservations return to refill until the first open settles.
        for (unsigned i = 1; i <= ts->minimum_unused; ++i)
        {
            if (i > 1)
                discard wloopProcessEvents(getWorkerLoop(0), 0);
            require(state->unused_count == i && fixture.handshake_count == i &&
                        state->connecting_count == min((uint32_t) kReverseClientMaxOpening, ts->minimum_unused - i),
                    "healthy refill lost a reservation or overtook a pending Init");
        }
    }
    else
    {
        require(state->unused_count == 0 && state->connecting_count == 4 && fixture.upstream_init_count == 4 &&
                    fixture.handshake_count == 4 && reverseclientOwnedPairCount(fixture.reverse, 0) == 4,
                "ordinary concurrent opens waited for remote Est or escaped the window");
    }
    for (reverseclient_pair_t *pair = state->owned_pairs; pair != NULL; pair = pair->next)
    {
        const uint64_t deadline = localidletableTestGetDeadline(pair->idle_handle);
        require(deadline >= 26500 && deadline <= 35500, "spare deadline outside the 15 percent jitter range");
    }
    quiesceAndDrain(&fixture);
    require(fixture.upstream_finish_count == (report_est ? 7U : 4U), "opening window lost Finish during drain");
    fixtureTeardown(&fixture);
}

static void testConnectingPairDrain(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    createFirstPair(&fixture);
    require(activeFixtureCount(&fixture) == 1, "connecting pair was not registered");

    quiesceAndDrain(&fixture);
    require(fixture.upstream_finish_count == 1, "connecting drain did not finish the initialized side once");
    require(fixture.downstream_finish_count == 0, "connecting drain finished an unpublished side");
    fixtureTeardown(&fixture);
}

static void testActivePairDrain(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);

    sbuf_t *payload = bufferpoolGetLargeBuffer(getWorkerBufferPool(0));
    sbufSetLength(payload, 64 + 7);
    getRandomBytes(sbufGetMutablePtr(payload), 64);
    reverseActivationWriteSize(sbufGetMutablePtr(payload), 64);
    memoryCopy(sbufGetMutablePtr(payload) + 64, "prebody", 7);
    fixture.expected_payload = payload;
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, payload);
    settleActivation(&fixture);
    require(fixture.downstream_init_count == 1, "active pair did not publish its downstream side");
    require(activeFixtureCount(&fixture) == 1, "active pair left the owner registry");
    require(fixture.expected_payload == NULL, "ordinary activation payload was lost");
    payload = bufferpoolGetLargeBuffer(getWorkerBufferPool(0));
    sbufSetLength(payload, 7);
    sbufWrite(payload, "prebody", 7);
    fixture.expected_payload = payload;
    tunnelPrevDownStreamPayload(fixture.prev, fixture.downstream_line, payload);
    require(fixture.expected_payload == NULL && fixture.payload_count == 2, "ordinary upstream payload was lost");

    quiesceAndDrain(&fixture);
    require(fixture.upstream_finish_count == 1 && fixture.downstream_finish_count == 1,
            "active drain did not finish both initialized sides exactly once");
    fixtureTeardown(&fixture);
}

#if WW_HAVE_SPLICE
static sbuf_t *privatePayload(void)
{
    sbuf_t *buf = bufferpoolGetSpliceBuffer(getWorkerBufferPool(0));
    require(buf != NULL, "failed to get ReverseClient splice input");
    require(write(sbufSpliceMetadata(buf).pipefd[1], "body", 4) == 4, "populate ReverseClient private pipe");
    buf->capacity = buf->initial_headroom + 4;
    sbufSetLength(buf, 4);
    sbufShiftLeft(buf, 3);
    sbufWrite(buf, "pre", 3);
    return buf;
}

static void testSpliceActivation(bool close_during_init)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.close_downstream_init = close_during_init;
    fixture.expected_splice       = true;
    fixture.expected_prefix       = 3;
    createFirstPair(&fixture);
    sbuf_t     *buf         = privatePayload();
    sbufShiftLeft(buf, kReverseActivationHeaderSize);
    reverseActivationWriteSize(sbufGetMutablePtr(buf), kReverseActivationHeaderSize);
    atomic_uint disposed    = 0;
    int         pipe_reader = -1;
    if (close_during_init)
    {
        pipe_reader = dup(sbufSpliceMetadata(buf).pipefd[0]);
        require(pipe_reader >= 0, "duplicate pipe reader for disposal observation");
        watchBufferDisposal(buf, &disposed);
    }
    else
        fixture.expected_payload = buf;
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, buf);
    if (! close_during_init)
        settleActivation(&fixture);
    require(fixture.downstream_init_count == 1, "splice activation missed downstream Init");
    if (close_during_init)
    {
        require(atomic_load(&disposed) == 1, "Init death did not dispose held splice exactly once");
        char    byte;
        ssize_t result = read(pipe_reader, &byte, 1);
        require(result == 0 || (result == -1 && errno == EAGAIN), "Init death left pipe bytes");
        close(pipe_reader);
        require(activeFixtureCount(&fixture) == 0, "Init death retained pair");
        require(masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 0, "Init death retained lines");
    }
    else
    {
        require(fixture.expected_payload == NULL && fixture.payload_count == 1, "activation lost payload");
        fixture.expected_payload = privatePayload();
        tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, fixture.expected_payload);
        fixture.expected_payload = privatePayload();
        tunnelPrevDownStreamPayload(fixture.prev, fixture.downstream_line, fixture.expected_payload);
        require(fixture.expected_payload == NULL && fixture.payload_count == 3, "established pair forwarding failed");
    }
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testPipeActivationPadding(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.expected_splice = true;
    fixture.expected_prefix = 0;
    createFirstPair(&fixture);
    uint8_t bytes[64 + 7];
    getRandomBytes(bytes, 64);
    reverseActivationWriteSize(bytes, 64);
    memoryCopy(bytes + 64, "prebody", 7);
    for (uint32_t offset = 0; offset < sizeof(bytes);)
    {
        uint32_t count = offset == 0 ? 2 : (uint32_t) sizeof(bytes) - offset;
        sbuf_t  *buf   = bufferpoolGetSpliceBuffer(getWorkerBufferPool(0));
        require(buf != NULL, "allocate pipe-backed activation");
        require(write(sbufSpliceMetadata(buf).pipefd[1], bytes + offset, count) == count, "populate pipe activation");
        buf->capacity = buf->initial_headroom + count;
        sbufSetLength(buf, count);
        if (offset != 0)
            fixture.expected_payload = buf;
        tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, buf);
        offset += count;
        require(fixture.downstream_init_count == (offset == sizeof(bytes) ? 1U : 0U),
                "pipe header activated too early");
    }
    settleActivation(&fixture);
    require(fixture.expected_payload == NULL && fixture.payload_count == 1,
            "pipe activation changed the application body");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}
#endif

static sbuf_t *activationPart(const uint8_t *bytes, uint32_t count)
{
    sbuf_t *buf = bufferpoolGetBestFit(getWorkerBufferPool(0), count, 32);
    sbufWrite(buf, bytes, count);
    sbufSetLength(buf, count);
    return buf;
}

static void activateDuringHandshake(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    nextPayload(next, line, buf);
    require(g_fixture->handshake_count == 1, "nested Resume sent a duplicate handshake");
    tunnelPrevDownStreamResume(g_fixture->next, line);
    const uint8_t prefix[] = {0, 0, 0, 4};
    tunnelPrevDownStreamPayload(g_fixture->next, line, activationPart(prefix, sizeof(prefix)));
}

static void testDeferredHandshake(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointPauseDuringInit);
    fixture.next->fnPayloadU = activateDuringHandshake;
    createFirstPair(&fixture);
    require(fixture.handshake_count == 0, "sent handshake while the transport was paused");
    tunnelPrevDownStreamResume(fixture.next, fixture.upstream_line);
    tunnelPrevDownStreamResume(fixture.next, fixture.upstream_line);
    require(fixture.handshake_count == 1 && fixture.downstream_init_count == 1 && fixture.downstream_resume_count == 1,
            "deferred handshake lost activation or mishandled Resume");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testCloseBeforeHandshake(bool early_activation)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointPauseDuringInit);
    createFirstPair(&fixture);
    line_t *line = fixture.upstream_line;
    lineRef(line);
    if (early_activation)
    {
        const uint8_t prefix[] = {0, 0, 0, 4};
        tunnelPrevDownStreamPayload(fixture.next, line, activationPart(prefix, 0));
        require(lineIsAlive(line), "empty input closed paused transport");
        tunnelPrevDownStreamPayload(fixture.next, line, activationPart(prefix, sizeof(prefix)));
    }
    else
    {
        tunnelCloseFrom(fixture.next, line, NULL);
    }
    require(! lineIsAlive(line) && fixture.handshake_count == 0 && fixture.downstream_init_count == 0 &&
                fixture.upstream_finish_count == (unsigned) early_activation,
            "pre-handshake close leaked a pair, reflected Finish or activated a destination");
    lineUnref(line);
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testIncompleteExpiry(endpoint_behavior_e behavior)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, behavior);
    createFirstPair(&fixture);
    if (behavior == kEndpointPauseDuringInit)
    {
        tunnelPrevDownStreamEst(fixture.next, fixture.upstream_line);
    }
    else if (behavior == kEndpointEstablish)
    {
        const uint8_t fragment[] = {0, 0};
        tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(fragment, 2));
    }
    expirePair(&fixture);
    const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    require(ts->workers[0].retry_timer != NULL && ts->workers[0].connecting_count == 0 &&
                ts->workers[0].owned_pairs == NULL && fixture.upstream_finish_count == 1,
            "incomplete startup expiry skipped recovery or kept a spare");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void checkRecoveryBatch(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    discard                             arg3;
    worker_t                           *worker  = worker_arg;
    reverseclient_fixture_t            *fixture = arg1;
    const reverseclient_tstate_t       *ts      = tunnelGetState(fixture->reverse);
    const reverseclient_worker_state_t *state   = &ts->workers[worker->wid];
    require(wloopCurrentThreadInNormalCallback(worker->loop), "open observer missed the owner wake");
    require(fixture->upstream_init_count == 1 && fixture->handshake_count == 0,
            "a rejected first Init did not hold the remaining reservations");
    require(state->retry_timer == NULL && state->connecting_count == 1 && state->owned_pairs != NULL &&
                state->open_feedback.line == state->owned_pairs->transport_line &&
                tunnelFeedbackPending(&state->open_feedback) && linePendingDispatchCount(fixture->upstream_line) != 0,
            "the first rejection ran before the end of the worker batch");
    ++*(unsigned *) arg2;
}

static void testHandshakeRefusal(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointRefuseAfterHandshake);
    reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    ts->minimum_unused         = 4;
    createFirstPair(&fixture);
    const reverseclient_worker_state_t *state = &ts->workers[0];
    require(fixture.handshake_count == 1 && ! tunnelFeedbackPending(&state->open_feedback) &&
                state->connecting_count == 0 && state->owned_pairs == NULL && state->retry_timer != NULL,
            "immediate handshake rejection did not settle the opening window");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void refuseAfterYield(tunnel_t *next, line_t *line)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPause(next, line);
    nextInit(next, line);
}

static void testPendingRejection(bool quiesce)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointRefuse);
    reverseclient_tstate_t       *ts    = tunnelGetState(fixture.reverse);
    reverseclient_worker_state_t *state = &ts->workers[0];
    ts->minimum_unused                  = 4;
    fixture.next->fnInitU               = refuseAfterYield;
    createFirstPair(&fixture);
    require(state->connecting_count == 1 && state->owned_pairs != NULL &&
                state->open_feedback.line == state->owned_pairs->transport_line && state->retry_timer == NULL &&
                tunnelFeedbackPending(&state->open_feedback) && linePendingDispatchCount(fixture.upstream_line) == 1,
            "pending Finish lost an opening or started another attempt");
    reverseclientRefill(fixture.reverse, 0);
    require(state->connecting_count == 1, "refill duplicated pending reservations");
    if (quiesce)
    {
        reverseclientTunnelOnWorkerQuiesce(fixture.reverse, 0, shutdownContext());
        require(! tunnelFeedbackPending(&state->open_feedback), "quiescence left an opening callback pending");
    }
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(state->connecting_count == 0 && state->owned_pairs == NULL && fixture.upstream_init_count == 1 &&
                fixture.handshake_count == 0 && (state->retry_timer != NULL) == ! quiesce,
            "queued rejection lost cleanup, started a second Init or failed to settle retry");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testRecovery(bool expire)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointRefuse);
    reverseclient_tstate_t       *ts    = tunnelGetState(fixture.reverse);
    reverseclient_worker_state_t *state = &ts->workers[0];
    ts->minimum_unused                  = 8;
    reverseclientRefill(fixture.reverse, 0);
    require(state->connecting_count == kReverseClientMaxOpening, "refill failed to reserve the opening window");
    unsigned observations = 0;
    require(sendWorkerMessageForceQueueWithCleanup(0, checkRecoveryBatch, NULL, &fixture, &observations, NULL) ==
                kWorkerMessageSubmitAccepted,
            "could not queue observer behind the open reservations");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(observations == 1 && fixture.handshake_count == 0 &&
                masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 0,
            "rejection lost the worker observation, sent a handshake or leaked a reservation");
    // All four reservations were in one batch. Only its first Init should have run.
    const uint32_t bases[] = {500, 1000, 2000, 4000, 8000, 16000, 30000, 30000};
    for (size_t i = 0; i < ARRAY_SIZE(bases); ++i)
    {
        wtimer_t *timer = state->retry_timer;
        require(timer != NULL && timer->exact_deadline && state->connecting_count == 0 && state->owned_pairs == NULL &&
                    fixture.upstream_init_count == i + 1,
                "failed open bypassed delayed recovery or retained a line");
        const uint32_t delay = ((wtimeout_t *) timer)->timeout;
        require(delay >= bases[i] - bases[i] / 4 && delay <= bases[i] + bases[i] / 4,
                "retry outside jittered exponential range");
        reverseclientRefill(fixture.reverse, 0);
        require(state->retry_timer == timer && state->connecting_count == 0,
                "refill replaced or bypassed an outstanding timer");
        if (i + 1 == ARRAY_SIZE(bases))
            fixture.behavior = kEndpointEstablish;
        wtimerTestMakePendingOneShot(timer);
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    }
    require(state->unused_count == 1 && state->connecting_count == 0 && state->retry_timer != NULL,
            "Est alone reset recovery or started concurrent trials");
    if (expire)
    {
        expirePair(&fixture);
    }
    else
    {
        wtimerTestMakePendingOneShot(state->retry_timer);
        const uint8_t prefix[] = {0, 0, 0, 4};
        tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(prefix, sizeof(prefix)));
    }
    require(state->retry_timer == NULL && state->retry_base_ms == 0 && state->connecting_count == 4,
            "healthy retirement or activation did not restore normal opening");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void resumeDuringDestinationInit(line_t *line)
{
    require(line == g_fixture->downstream_line, "destination Init used the wrong line");
    tunnelPrevDownStreamResume(g_fixture->next, g_fixture->upstream_line);
}

static void payloadDuringReplayedPause(line_t *line)
{
    require(line == g_fixture->downstream_line && g_fixture->downstream_init_returned &&
                g_fixture->delivered_buffers == 0,
            "pending Pause was delivered before Init returned or after the initial body");
    tunnelPrevDownStreamPayload(g_fixture->next, g_fixture->upstream_line, activationPart((const uint8_t *) "last", 4));
}

static void closeDuringReplayedPause(line_t *line)
{
    payloadDuringReplayedPause(line);
    discard wloopCloseNormalAdmission(getWorkerLoop(lineGetWID(line)));
    tunnelCloseFrom(g_fixture->prev, line, NULL);
}

typedef enum startup_pause_case_e
{
    kStartupPauseReplay,
    kStartupPauseCancelBeforeInit,
    kStartupPauseCancelDuringInit,
    kStartupPauseClose
} startup_pause_case_e;

static void testStartupPause(startup_pause_case_e mode)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.capture_application = fixture.nested_during_init = true;
    createFirstPair(&fixture);
    tunnelPrevDownStreamPause(fixture.next, fixture.upstream_line);
    tunnelPrevDownStreamPause(fixture.next, fixture.upstream_line);
    require(fixture.downstream_pause_count == 0, "Pause reached the destination before Init");
    if (mode == kStartupPauseCancelBeforeInit)
        tunnelPrevDownStreamResume(fixture.next, fixture.upstream_line);
    else if (mode == kStartupPauseCancelDuringInit)
        fixture.during_downstream_init = resumeDuringDestinationInit;
    else
        fixture.on_downstream_pause =
            mode == kStartupPauseClose ? closeDuringReplayedPause : payloadDuringReplayedPause;
    require(fixture.downstream_resume_count == 0, "Resume reached the destination before Init");

    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    settleActivation(&fixture);
    if (mode == kStartupPauseClose)
    {
        require(fixture.downstream_pause_count == 1 && fixture.delivered_buffers == 0 &&
                    activeFixtureCount(&fixture) == 0 &&
                    masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == (fixture.replacement ? 2 : 0) &&
                    fixture.upstream_finish_count == 1 && fixture.downstream_finish_count == 0,
                "Finish from replayed Pause leaked retained input, owned lines or reflected Finish");
    }
    else
    {
        const bool replay = mode == kStartupPauseReplay;
        require(fixture.downstream_pause_count == (replay ? 1U : 0U) &&
                    fixture.application_length == (replay ? 12U : 8U) &&
                    memcmp(fixture.application, "headtaillast", fixture.application_length) == 0,
                "startup Pause was lost, replayed after Resume, or reordered admitted application data");
        fixture.on_downstream_pause = NULL;
        unsigned prior_resumes      = fixture.downstream_resume_count;
        const unsigned prior_pauses       = fixture.upstream_pause_count;
        const unsigned prior_releases     = fixture.upstream_resume_count;
        require(prior_pauses == 1 && prior_releases == 1, "startup FIFO did not hold and release its producer once");
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelPrevDownStreamPause(fixture.next, fixture.upstream_line);
            tunnelPrevDownStreamPause(fixture.prev, fixture.downstream_line);
        }
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelPrevDownStreamResume(fixture.next, fixture.upstream_line);
            tunnelPrevDownStreamResume(fixture.prev, fixture.downstream_line);
        }
        require(fixture.downstream_pause_count == (replay ? 3U : 2U) &&
                    fixture.downstream_resume_count == prior_resumes + 2 &&
                    fixture.upstream_pause_count == prior_pauses + 2 &&
                    fixture.upstream_resume_count == prior_releases + 2,
                "active Pause/Resume notifications were dropped or mapped to the wrong half");
    }
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testActivationBeforeEst(bool est_between_fragments)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    fixture.capture_application = true;
    createFirstPair(&fixture);
    reverseclient_tstate_t     *ts      = tunnelGetState(fixture.reverse);
    reverseclient_worker_state_t *state   = &ts->workers[0];
    const uint8_t               bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    uint32_t                    offset  = 0;
    if (est_between_fragments)
    {
        tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, 2));
        require(currentPair(&fixture)->phase == kReverseClientPairConnecting && state->connecting_count == 1 &&
                    state->unused_count == 0 && fixture.downstream_init_count == 0,
                "partial activation changed connection accounting or opened the destination");
        tunnelPrevDownStreamEst(fixture.next, fixture.upstream_line);
        tunnelPrevDownStreamEst(fixture.next, fixture.upstream_line);
        require(state->connecting_count == 0 && state->unused_count == 1,
                "repeated Est changed unused connection accounting");
        offset = 2;
    }
    tunnelPrevDownStreamPayload(
        fixture.next, fixture.upstream_line, activationPart(bytes + offset, sizeof(bytes) - offset));
    settleActivation(&fixture);
    require(currentPair(&fixture)->phase == kReverseClientPairActive && fixture.downstream_init_count == 1 &&
                fixture.application_length == 4 && memcmp(fixture.application, "head", 4) == 0,
            "activation depended on Est or lost its coalesced application body");
    tunnelPrevDownStreamEst(fixture.next, fixture.upstream_line);
    tunnelPrevDownStreamEst(fixture.next, fixture.upstream_line);
    require(lineIsEstablished(fixture.upstream_line) && currentPair(&fixture)->phase == kReverseClientPairActive &&
                state->connecting_count == 1 && state->unused_count == 0 &&
                atomicLoadU32Relaxed(&ts->active_pairs) == 1 && activeFixtureCount(&fixture) == 1 &&
                fixture.handshake_count == 1 && fixture.downstream_init_count == 1,
            "late/repeated Est repeated protocol work or changed active/replacement connection accounting");
    quiesceAndDrain(&fixture);
    require(state->connecting_count == 0 && state->unused_count == 0 && atomicLoadU32Relaxed(&ts->active_pairs) == 0,
            "early activation left connection accounting after drain");
    fixtureTeardown(&fixture);
}

static void testFragmentedActivation(uint32_t size)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);
    uint8_t *bytes = memoryAllocate(size);
    getRandomBytes(bytes, size);
    reverseActivationWriteSize(bytes, size);
    /* Every header byte arrives separately; padding then crosses deliveries. */
    for (uint32_t offset = 0; offset < size;)
    {
        uint32_t count = offset < 4 ? 1 : min(137U, size - offset);
        tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes + offset, count));
        offset += count;
        require(fixture.downstream_init_count == (offset == size ? 1U : 0U),
                "destination opened before activation completed");
    }
    memoryFree(bytes);
    settleActivation(&fixture);
    require(fixture.downstream_init_count == 1 && fixture.payload_count == 0, "padding reached the destination");
    fixture.expected_payload = activationPart((const uint8_t *) "prebody", 7);
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, fixture.expected_payload);
    require(fixture.expected_payload == NULL && fixture.payload_count == 1, "direct data after activation changed");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testInvalidActivation(uint32_t size, bool truncated)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);
    workerMessagesCloseAdmission(getWorker(0));
    discard wloopCloseNormalAdmission(getWorkerLoop(0));
    wloopBeginQuiesce(getWorkerLoop(0));
    uint8_t header[4];
    reverseActivationWriteSize(header, size);
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(header, truncated ? 3 : 4));
    require(fixture.downstream_init_count == 0, "invalid/incomplete activation opened destination");
    require(activeFixtureCount(&fixture) == (truncated ? 1U : 0U), "invalid activation did not close pair");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testActivationInitOrdering(bool overflow)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_during_init = fixture.capture_application = true;
    fixture.nested_overflow                                  = overflow;
    createFirstPair(&fixture);
    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    settleActivation(&fixture);
    if (overflow)
        require(activeFixtureCount(&fixture) == 0 && fixture.application_length == 0,
                "nested activation overflow did not close without leaking payload");
    else
        require(fixture.application_length == 8 && memcmp(fixture.application, "headtail", 8) == 0,
                "nested destination Init input overtook coalesced application data");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testActivationBufferLimit(bool overflow, bool empty)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_count = kReverseClientActivationDeliveries + (overflow ? 1 : 0);
    fixture.nested_size  = empty ? 0 : 1;
    createFirstPair(&fixture);
    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    settleActivation(&fixture);
    if (overflow && ! empty)
        require(activeFixtureCount(&fixture) == 0 && fixture.delivered_buffers == 0,
                "activation accepted more than 1024 nested activation deliveries or leaked data after refusal");
    else
        require(activeFixtureCount(&fixture) == 1 &&
                    fixture.delivered_buffers == (empty ? 1 : 1 + kReverseClientActivationDeliveries) &&
                    fixture.delivered_bytes == (empty ? 4 : 4 + kReverseClientActivationDeliveries),
                "activation refused the inclusive activation delivery limit, counted empty input, or lost FIFO bytes");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testActivationPressure(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_during_init = fixture.capture_application = fixture.delayed_pause = true;
    createFirstPair(&fixture);
    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    settleActivation(&fixture);
    require(! fixture.delayed_pause && fixture.delivered_buffers == 1 && fixture.application_length == 4 &&
                fixture.upstream_resume_count == 0 && ! memcmp(fixture.application, "head", 4),
            "deferred destination Pause released older input or the source hold");
    tunnelPrevDownStreamResume(fixture.prev, fixture.downstream_line);
    settleActivation(&fixture);
    require(fixture.delivered_buffers == 2 && fixture.application_length == 8 && fixture.upstream_resume_count == 1 &&
                ! memcmp(fixture.application, "headtail", 8),
            "destination Resume did not finish setup exactly once");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testBlockedActivation(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_during_init = fixture.capture_application = true;
    createFirstPair(&fixture);
    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    line_t *destination = fixture.downstream_line;
    tunnelBlockUpstreamPayload(fixture.prev, destination);
    settleActivation(&fixture);
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(destination, fixture.reverse))->pair;
    require(tunnelPayloadPending(destination, true) && ! tunnelDispatchHasFeedback(destination) &&
                fixture.upstream_resume_count == 0 && ! fixture.delivered_buffers &&
                bufferqueueGetEntryCount(&pair->activation.pending) == 1,
            "parked initial body advanced activation or released its source");
    tunnelUnblockUpstreamPayload(fixture.prev, destination);
    require(fixture.delivered_buffers == 2 && fixture.application_length == 8 && fixture.upstream_resume_count == 1 &&
                ! memcmp(fixture.application, "headtail", 8),
            "activation did not continue after delivery became ready");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

typedef enum activation_drain_e
{
    kActivationResume,
    kActivationExpired,
    kActivationDestinationLost,
    kActivationStop,
    kActivationTimerRefused,
} activation_drain_t;

static void testTransportFinishDuringActivation(activation_drain_t mode)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_during_init = fixture.capture_application = true;
    createFirstPair(&fixture);
    const uint8_t bytes[]   = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    line_t       *transport = fixture.upstream_line;
    lineRef(transport);
    tunnelPrevDownStreamPayload(fixture.next, transport, activationPart(bytes, sizeof(bytes)));
    line_t *destination = fixture.downstream_line;
    lineRef(destination);
    tunnelPrevDownStreamPause(fixture.prev, destination);
    if (mode == kActivationTimerRefused)
    {
        discard wloopRequestQuiesce(getWorkerLoop(0));
        wloopBeginQuiesce(getWorkerLoop(0));
    }
    tunnelCloseFrom(fixture.next, transport, NULL);
    twfReleaseObservedLine(transport);
    require(fixture.upstream_finish_count == 0 && ! fixture.delivered_buffers,
            "transport EOF reflected Finish or delivered through destination Pause");

    if (mode != kActivationTimerRefused)
    {
        require(lineIsAlive(destination), "source EOF prematurely retired the destination");
        reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(destination, fixture.reverse))->pair;
        require(pair && ! pair->transport_line && pair->drain.timer,
                "drain retained a departed source or lacked a timer");
        const uint64_t deadline = pair->drain.deadline_ms;
        tunnelPrevDownStreamPause(fixture.prev, destination);
        require(pair->drain.deadline_ms == deadline, "repeat Pause extended activation drain");
        if (mode == kActivationStop)
        {
            quiesceFixture(&fixture);
            reverseclientTunnelOnWorkerStop(fixture.reverse, 0, shutdownContext());
        }
        else if (mode == kActivationExpired)
        {
            fixture.tracking_refill = true;
            pair->drain.deadline_ms = getHRTimeUs() / 1000U;
            require(wtimerReset(pair->drain.timer, 1), "could not advance drain deadline");
            for (unsigned i = 0; i < 6 && lineIsAlive(destination); ++i)
                discard wloopProcessEvents(getWorkerLoop(0), 10);
        }
        else if (mode == kActivationDestinationLost)
            tunnelCloseFrom(fixture.prev, destination, NULL);
        else
        {
            tunnelPrevDownStreamResume(fixture.prev, destination);
            settleActivation(&fixture);
        }
    }

    require(fixture.downstream_finish_count == (mode == kActivationDestinationLost ? 0U : 1U),
            "surviving destination received duplicate or reflected Finish");
    require(fixture.application_length == (mode == kActivationResume ? 8U : 0U) &&
                memcmp(fixture.application, "headtail", fixture.application_length) == 0,
            "activation drain changed order or leaked bytes after refusal");
    twfReleaseObservedLine(destination);
    if (mode != kActivationStop)
        quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testInitialBodyLimit(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);
    sbuf_t *buf = bufferpoolGetBestFit(getWorkerBufferPool(0), kReverseClientPendingBytes + 5, 32);
    reverseActivationWriteSize(sbufGetMutablePtr(buf), 4);
    memorySet(sbufGetMutablePtr(buf) + 4, 'x', kReverseClientPendingBytes + 1);
    sbufSetLength(buf, kReverseClientPendingBytes + 5);
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, buf);
    require(activeFixtureCount(&fixture) == 0 && fixture.downstream_init_count == 0 && fixture.delivered_buffers == 0,
            "oversized retained initial body opened the destination or escaped its budget");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testReentrantInitClose(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointCloseDuringInit);
    createFirstPair(&fixture);

    require(activeFixtureCount(&fixture) == 0, "reentrant Init close retained the pair registry entry");
    require(masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 0,
            "reentrant Init close retained an owner-created line");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testFinishBeforeDrainDoesNotDuplicateClose(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);

    workerMessagesCloseAdmission(getWorker(0));
    discard wloopCloseNormalAdmission(getWorkerLoop(0));
    wloopBeginQuiesce(getWorkerLoop(0));
    tunnelCloseFrom(fixture.next, fixture.upstream_line, NULL);
    require(activeFixtureCount(&fixture) == 0, "adjacent Finish retained the pair");
    reverseclientTunnelOnWorkerQuiesce(fixture.reverse, 0, shutdownContext());
    reverseclientTunnelOnWorkerStop(fixture.reverse, 0, shutdownContext());
    require(fixture.upstream_finish_count == 0 && fixture.downstream_finish_count == 0,
            "adjacent Finish reflected or worker drain duplicated it");
    fixtureTeardown(&fixture);
}

static void testActiveFinishClosesOwnedLines(bool from_destination)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);
    const uint8_t activation[] = {0, 0, 0, 4};
    tunnelPrevDownStreamPayload(fixture.next, fixture.upstream_line, activationPart(activation, sizeof(activation)));
    require(fixture.downstream_init_count == 1, "activation did not initialize the destination");
    lineRef(fixture.upstream_line);
    lineRef(fixture.downstream_line);
    if (from_destination)
        tunnelCloseFrom(fixture.prev, fixture.downstream_line, NULL);
    else
        tunnelCloseFrom(fixture.next, fixture.upstream_line, NULL);
    require(! lineIsAlive(fixture.upstream_line) && ! lineIsAlive(fixture.downstream_line),
            "owner Finish returned with a live pair member");
    require(activeFixtureCount(&fixture) == 0, "owner Finish retained an active pair");
    lineUnref(fixture.downstream_line);
    lineUnref(fixture.upstream_line);

    quiesceAndDrain(&fixture);
    require(fixture.upstream_finish_count == (from_destination ? 1U : 0U) &&
                fixture.downstream_finish_count == (from_destination ? 0U : 1U),
            "Finish did not reach exactly the opposite line's receiver");
    fixtureTeardown(&fixture);
}

static void testDueSpareSurvivesQuiesce(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    createFirstPair(&fixture);

    const reverseclient_tstate_t *ts        = tunnelGetState(fixture.reverse);
    local_idle_table_t           *deadlines = ts->workers[0].spare_deadlines;
    local_idle_item_t            *item      = currentPair(&fixture)->idle_handle;
    require(item != NULL && item->table == deadlines, "missing owner-local spare deadline");
    // Make expiration due but close normal admission before the next timer sweep.
    localidletableTestSetNowMS(deadlines, localidletableTestGetDeadline(item));
    quiesceFixture(&fixture);
    require(ts->workers[0].spare_deadlines == deadlines && localidletableTestIsQuiesced(deadlines) &&
                localidletableGetItemCount(deadlines) == 1 && fixture.upstream_finish_count == 0 &&
                activeFixtureCount(&fixture) == 1,
            "quiescence left the timer active or retired a due spare before owner drain");
    drainFixture(&fixture);
    require(fixture.upstream_finish_count == 1, "due spare did not close exactly once during worker drain");
    fixtureTeardown(&fixture);
}

static void expectNoPairWork(reverseclient_fixture_t *fixture)
{
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    require(ts->workers[0].connecting_count == 0 && ts->workers[0].unused_count == 0 &&
                reverseclientOwnedPairCount(fixture->reverse, 0) == 0 && ts->workers[0].spare_deadlines == NULL &&
                masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == 0 &&
                fixture->upstream_init_count == 0 && fixture->upstream_finish_count == 0 &&
                fixture->downstream_finish_count == 0,
            "rejected or canceled pair start left a reservation, line or callback");
}

static void testCanceledRefillAndOpen(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    reverseclientQueueInitialRefill(fixture.reverse, 0);
    require(ts->workers[0].connecting_count == 0, "queued initial refill reserved a pair too early");
    reverseclientRefill(fixture.reverse, 0);
    require(ts->workers[0].connecting_count == 1, "queued open did not reserve exactly one pair");

    quiesceAndDrain(&fixture);
    for (unsigned int attempt = 0; attempt < 3; ++attempt)
    {
        reverseclientRefill(fixture.reverse, 0);
    }
    expectNoPairWork(&fixture);
    require(! applicationShutdownWasRequested(), "terminal queue cancellation requested shutdown");
    fixtureTeardown(&fixture);
}

#ifdef WW_REVERSECLIENT_QUEUE_LINK_WRAP
static void testRefillRacingClosure(bool during_dispatch)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    wloop_t *loop = getWorkerLoop(0);
    if (during_dispatch)
        capture_next_wake = loop;
    else
    {
        /* Close queue admission after the refill reserves an open. */
        close_admission_on_loop = loop;
    }
    reverseclientRefill(fixture.reverse, 0);
    if (during_dispatch)
    {
        const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
        require(ts->workers[0].connecting_count == 1, "dispatch race did not queue a reserved open");
        discard wloopProcessEvents(loop, 0);
        require(activeFixtureCount(&fixture) == 1 && fixture.upstream_init_count == 1,
                "final admitted turn did not finish its reserved open");
    }
    else
        expectNoPairWork(&fixture);
    require(capture_next_wake == NULL && close_admission_on_loop == NULL && ! wloopIsQuiescing(loop),
            "request unexpectedly closed the admitted normal turn");
    require(! applicationShutdownWasRequested(), "expected admission refusal requested shutdown");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testStartupWakeRefusal(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    refuse_next_wake = getWorkerLoop(0);
    reverseclientQueueInitialRefill(fixture.reverse, 0);
    require(refuse_next_wake == NULL && applicationShutdownWasRequested() &&
                applicationShutdownGetReason() == kApplicationShutdownReasonSubsystemFailure &&
                applicationShutdownGetExitCode() == 1,
            "initial refill wake failure did not reach the application shutdown controller");
    expectNoPairWork(&fixture);
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}
#endif

static void waitForFlag(atomic_bool *flag, const char *failure)
{
    const unsigned int started = getTickMS();
    while (! atomicLoadExplicit(flag, memory_order_acquire))
    {
        require(getTickMS() - started < 5000U, failure);
        wwSleepMS(1);
    }
}

static void startupInit(tunnel_t *next, line_t *line)
{
    reverseclient_fixture_t *fixture = g_fixture;
    const wid_t              wid     = lineGetWID(line);
    require(next == fixture->next && wid < ARRAY_SIZE(fixture->startup_lines) && currentThreadOwnsWorker(wid) &&
                fixture->startup_lines[wid] == NULL,
            "startup created a duplicate pair or ran Init outside its owner");
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    const reverseclient_lstate_t *ls = lineGetState(line, fixture->reverse);
    require(ts->workers[wid].spare_deadlines != NULL && ls->pair->idle_handle != NULL &&
                ls->pair->idle_handle->table == ts->workers[wid].spare_deadlines &&
                localidletableGetItemCount(ts->workers[wid].spare_deadlines) == 1,
            "startup did not publish the deadline on the line owner before Init");
    fixture->startup_lines[wid] = line;
}

static void startupPayload(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    reverseclient_fixture_t *fixture = g_fixture;
    const wid_t              wid     = lineGetWID(line);
    require(next == fixture->next && fixture->startup_lines[wid] == line && sbufGetLength(buf) == 1 &&
                sbufReadUI8(buf) == 0x5A,
            "startup did not send the reverse handshake on its owner's line");
    lineReuseBuffer(line, buf);
    atomicStoreExplicit(&fixture->startup_ready[wid], true, memory_order_release);
}

static void startupFinish(tunnel_t *next, line_t *line)
{
    reverseclient_fixture_t      *fixture = g_fixture;
    const wid_t                   wid     = lineGetWID(line);
    const reverseclient_lstate_t *ls      = lineGetState(line, fixture->reverse);
    require(next == fixture->next && fixture->startup_lines[wid] == line && ls->pair == NULL,
            "worker drain called Finish before detaching its startup pair");
    ++fixture->startup_finishes[wid];
}

static void drainStartupWorker(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard                  arg2;
    discard                  arg3;
    reverseclient_fixture_t *fixture = arg1;
    require(workerRequestQuiesceWithContext(worker, wwLifecycleStartupRollback()),
            "second worker could not request its own stop");
    /* This fixture drains its unregistered component on the owner callback.
     * Stop producer admission first; the worker enters quiescence on return. */
    workerMessagesCloseAdmission(worker);
    reverseclientTunnelOnWorkerQuiesce(fixture->reverse, worker->wid, shutdownContext());
    workerMessagesCleanupPending(worker);
    reverseclientTunnelOnWorkerStop(fixture->reverse, worker->wid, shutdownContext());
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    require(reverseclientOwnedPairCount(fixture->reverse, worker->wid) == 0 &&
                ts->workers[worker->wid].spare_deadlines == NULL,
            "second worker retained its startup pair or local table");
    atomicStoreExplicit(&fixture->other_worker_drained, true, memory_order_release);
}

static void testMultiworkerStartup(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    fixture.next->fnInitU    = startupInit;
    fixture.next->fnPayloadU = startupPayload;
    fixture.next->fnFinU     = startupFinish;
    atomic_init(&fixture.other_worker_drained, false);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        atomic_init(&fixture.startup_ready[wid], false);
    }

    reverseclientTunnelOnStart(fixture.reverse);
    const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    require(ts->workers[0].connecting_count == 0 && ts->workers[1].connecting_count == 0 &&
                ts->workers[0].spare_deadlines == NULL && ts->workers[1].spare_deadlines == NULL,
            "main-thread startup reserved open slots or created a deadline table before the owner callbacks");
    /* Production queues component starts before releasing event workers.
     * The queued commands now run concurrently on two actual owner threads. */
    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);

    discard wloopProcessEvents(getWorkerLoop(0), 0);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(atomicLoadExplicit(&fixture.startup_ready[0], memory_order_acquire),
            "startup did not create its first pair on worker 0");
    waitForFlag(&fixture.startup_ready[1], "startup did not create its first pair on worker 1");

    require(sendWorkerMessageForceQueueWithCleanup(
                1, (WorkerMessageCallback) drainStartupWorker, NULL, &fixture, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "could not schedule the second owner's startup drain");
    waitForFlag(&fixture.other_worker_drained, "second worker did not drain its pair");
    require(workerWaitForPhase(getWorker(1), kWorkerLifecycleQuiesced, 5000),
            "second worker did not finish its final callback turn");
    quiesceAndDrain(&fixture);
    require(fixture.startup_finishes[0] == 1 && fixture.startup_finishes[1] == 1,
            "startup pair cleanup did not notify both initialized sides exactly once");
    require(! applicationShutdownWasRequested(), "startup owner drain requested shutdown");
    fixtureTeardown(&fixture);
}

static void teardownGlobalState(void)
{
    ww_lifecycle_context_t        selected;
    const ww_lifecycle_context_t *context =
        applicationShutdownGetSelectedContext(&selected) ? &selected : wwLifecycleStartupRollback();
    worker_t *worker0 = getWorker(0);
    worker_t *worker1 = getWorker(1);
    require(workerRequestQuiesceWithContext(worker1, context), "failed to request worker-1 quiesce");
    require(workerInstallApplicationQuiesceRequest(worker0, context) != kWorkerQuiesceRequestUnavailable,
            "failed to install worker-0 shutdown context");
    workerPerformQuiesce(worker0, context);
    require(workerWaitForPhase(worker1, kWorkerLifecycleQuiesced, 5000), "worker 1 failed to quiesce");
    require(workerRequestDrain(worker0), "failed to request worker-0 drain");
    require(workerRequestDrain(worker1), "failed to request worker-1 drain");
    workerPerformDrain(worker0, context);
    require(workerWaitForPhase(worker1, kWorkerLifecycleDrained, 5000), "worker 1 failed to drain");
    require(workerRequestTeardown(worker0), "failed to request worker-0 teardown");
    require(workerRequestTeardown(worker1), "failed to request worker-1 teardown");
    workerPerformTeardown(worker0);
    require(workerJoin(worker1), "failed to join worker 1");
    destroyGlobalState();
}

int main(void)
{
    testCaseSet("reverseclient_owner_drain_test");
    static char            log_off[]         = "OFF";
    ww_construction_data_t init_data         = {0};
    init_data.workers_count                  = 2;
    init_data.ram_profile                    = kRamProfileS1Memory;
    init_data.mtu_size                       = 1500;
    init_data.internal_logger_data.log_level = log_off;
    init_data.core_logger_data.log_level     = log_off;
    init_data.network_logger_data.log_level  = log_off;
    init_data.dns_logger_data.log_level      = log_off;
    require(wwStartupSucceeded(createGlobalState(init_data)), "failed to create ReverseClient owner test state");
    testSpliceInventoryInitialize(32);

    globalstateUpdateAllocationPadding(32);
#if WW_HAVE_SPLICE
    testSpliceActivation(false);
    testSpliceActivation(true);
    testPipeActivationPadding();
#endif
    testSettings();
    testOpeningWindow(true);
    testOpeningWindow(false);
    testHandshakeRefusal();
    testPendingRejection(false);
    testPendingRejection(true);
    testDeferredHandshake();
    testCloseBeforeHandshake(false);
    testCloseBeforeHandshake(true);
    testIncompleteExpiry(kEndpointLeaveConnecting);
    testIncompleteExpiry(kEndpointPauseDuringInit);
    testIncompleteExpiry(kEndpointEstablish);
    testRecovery(false);
    testRecovery(true);
    testConnectingPairDrain();
    testActivePairDrain();
    testStartupPause(kStartupPauseReplay);
    testStartupPause(kStartupPauseCancelBeforeInit);
    testStartupPause(kStartupPauseCancelDuringInit);
    testStartupPause(kStartupPauseClose);
    testActivationBeforeEst(false);
    testActivationBeforeEst(true);
    testFragmentedActivation(4);
    testFragmentedActivation(64);
    testFragmentedActivation(4097);
    testFragmentedActivation(kReverseActivationMaxSize);
    testInvalidActivation(0, false);
    testInvalidActivation(3, false);
    testInvalidActivation(kReverseActivationMaxSize + 1, false);
    testInvalidActivation(UINT32_MAX, false);
    testInvalidActivation(64, true);
    testActivationInitOrdering(false);
    testActivationInitOrdering(true);
    testActivationBufferLimit(false, false);
    testActivationBufferLimit(true, false);
    testActivationBufferLimit(true, true);
    testActivationPressure();
    testBlockedActivation();
    for (activation_drain_t mode = kActivationResume; mode <= kActivationTimerRefused; ++mode)
        testTransportFinishDuringActivation(mode);
    testInitialBodyLimit();
    testReentrantInitClose();
    testFinishBeforeDrainDoesNotDuplicateClose();
    testActiveFinishClosesOwnedLines(false);
    testActiveFinishClosesOwnedLines(true);
    testDueSpareSurvivesQuiesce();
    testCanceledRefillAndOpen();
    testMultiworkerStartup();
#ifdef WW_REVERSECLIENT_QUEUE_LINK_WRAP
    testRefillRacingClosure(false);
    testRefillRacingClosure(true);
    testStartupWakeRefusal();
#endif

    teardownGlobalState();
    puts("ReverseClient owner drain tests passed");
    return 0;
}
