/*
 * Covers: reverseclient owner drain; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testConnectingPairDrain, testActivePairDrain, testSpliceActivation, testStartupPause,
 * testActivationBeforeEst, testReentrantInitClose, testFinishBeforeDrainDoesNotDuplicateClose,
 * testDueSpareSurvivesQuiesce, startup hold, bounded opening, recovery, settings and stop races
 * CTest: waterwall.reverseclient_owner_drain_unit
 */
#include "Bridge/peer.h"
#include "ReverseClient/structure.h"
#include "fixtures/payload_gate.h"
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
#include "fixtures/controlled_clock.h"
#include <sys/wait.h>
#include <unistd.h>
#endif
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
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"
#include "worker_messages.h"

typedef enum endpoint_behavior_e
{
    kEndpointLeaveConnecting = 0,
    kEndpointEstablish,
    kEndpointCloseDuringInit,
    kEndpointRefuse,
    kEndpointRefuseAfterHandshake,
    kEndpointPauseDuringInit,
    kEndpointActivationThroughRelay
} endpoint_behavior_e;

typedef struct reverseclient_fixture_s
{
    twf_payload_gate_t  gate;
    tunnel_t           *prev;
    tunnel_t           *reverse;
    tunnel_t           *next;
    tunnel_chain_t     *chain;
    tunnel_t           *reverse_bridge, *service_bridge, *relay;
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
    unsigned int        upstream_finish_count, upstream_abort_count, downstream_abort_count;
    unsigned int        downstream_finish_count;
    unsigned int        handshake_count;
    bool                held_at_init;
    bool                downstream_init_returned;
    void (*during_downstream_init)(line_t *line);
    void (*after_held_init)(line_t *line);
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
static _Thread_local uint32_t     reservations_at_refusal;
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
        const reverseclient_tstate_t *ts = tunnelGetState(g_fixture->reverse);
        reservations_at_refusal          = ts->workers[0].refill.connecting_count;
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
        tunnelPrevDownstreamEst(fixture->next, line);
    }
    else if (fixture->behavior == kEndpointRefuse)
    {
        tunnelCloseFrom(fixture->next, line);
    }
    else if (fixture->behavior == kEndpointPauseDuringInit)
    {
        tunnelHoldPressure(fixture->next, line, true);
        tunnelReleaseInput(fixture->next, line, true);
        require(fixture->handshake_count == 0, "release inside Init sent a premature handshake");
        tunnelHoldPressure(fixture->next, line, true);
    }
    else if (fixture->behavior == kEndpointCloseDuringInit)
    {
        discard wloopRequestQuiesce(getWorkerLoop(lineGetWID(line)));
        tunnelCloseFrom(fixture->next, line);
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

static void checkCarrierPayload(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    if (line == g_fixture->replacement)
    {
        require(sbufGetLength(buf) == 1 && sbufReadUI8(buf) == 0x5A, "replacement sent application bytes");
        lineReuseBuffer(line, buf);
        return;
    }
    require(line == g_fixture->upstream_line, "upstream payload used the wrong paired line");
    checkPayload(line, buf);
    if (g_fixture->behavior == kEndpointRefuseAfterHandshake)
        tunnelCloseFrom(next, line);
}

static input_result_t nextPayload(tunnel_t *next, line_t *line, input_t *input)
{
    checkCarrierPayload(next, line, inputTake(input));
    return kInputReady;
}

static void endpointCleanup(tunnel_t *self, line_t *line, line_cleanup_reason_t reason)
{
    if (reason != kLineCleanupAbort)
        return;
    reverseclient_fixture_t *fixture = g_fixture;
    const wid_t              wid     = lineGetWID(line);
    if (self == fixture->prev)
        ++fixture->downstream_abort_count;
    else if (line == fixture->startup_lines[wid])
        ++fixture->startup_finishes[wid];
    else if (line == fixture->replacement)
        ++fixture->replacement_finishes;
    else
        ++fixture->upstream_abort_count;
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

static void prevInit(tunnel_t *prev, line_t *line)
{
    discard prev;
    g_fixture->downstream_line = line;
    g_fixture->downstream_init_count++;
    g_fixture->held_at_init = tunnelConsumerPaused(prev, line, false);
    if (g_fixture->after_held_init && g_fixture->held_at_init)
        tunnelDownstreamEst(prev, line);
    if (g_fixture->close_downstream_init)
    {
        discard wloopRequestQuiesce(getWorkerLoop(lineGetWID(line)));
        tunnelCloseFrom(g_fixture->prev, line);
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
            tunnelPrevDownstreamPayload(g_fixture->next, upstream, buf);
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
        tunnelPrevDownstreamPayload(g_fixture->next, g_fixture->upstream_line, buf);
    }
    if (g_fixture->during_downstream_init)
        g_fixture->during_downstream_init(line);
    g_fixture->downstream_init_returned = true;
}

static input_result_t prevPayload(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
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
                tunnelPrevDownstreamEst(prev, line);
            tunnelHoldPressure(prev, line, true);
        }
    }
    else if (g_fixture->expected_payload != NULL)
        checkPayload(line, buf);
    else
        lineReuseBuffer(line, buf);
    return kInputReady;
}

static void prevFinish(tunnel_t *prev, line_t *line)
{
    require(prev == g_fixture->prev && line == g_fixture->downstream_line, "Finish used the wrong destination line");
    const reverseclient_lstate_t *ls = lineGetState(line, g_fixture->reverse);
    require(ls->pair == NULL, "destination line remained associated during Finish");
    g_fixture->downstream_finish_count++;
}

static void duringHold(tunnel_t *prev, line_t *line)
{
    require(tunnelConsumerPaused(prev, line, false), "destination lost its hold during Init");
    g_fixture->after_held_init(line);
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

    static node_t reverse_node = {.type = (char *) "ReverseClient"};
    fixture->prev              = tunnelCreate(NULL, 0, 0);
    fixture->reverse           = reverseclientTunnelCreate(&reverse_node);
    fixture->next = tunnelCreate(NULL, 0, 0);
    require(fixture->prev != NULL && fixture->reverse != NULL && fixture->next != NULL,
            "failed to create ReverseClient owner fixture tunnels");

    fixture->next->fnInitU               = nextInit;
    fixture->next->fnPayloadU            = nextPayload;
    fixture->next->fnFinishU             = nextFinish;
    fixture->next->onLineCleanup         = endpointCleanup;
    fixture->prev->onLineCleanup         = endpointCleanup;
    fixture->prev->fnInitU               = prevInit;
    fixture->prev->fnEstD                = duringHold;
    fixture->prev->fnPayloadU            = prevPayload;
    fixture->prev->fnFinishU             = prevFinish;

    static node_t bridge_node = {.type = (char *) "Bridge"};
    fixture->reverse_bridge   = tunnelCreate(&bridge_node, sizeof(bridge_tstate_t), 0);
    fixture->service_bridge   = tunnelCreate(&bridge_node, sizeof(bridge_tstate_t), 0);
    require(fixture->reverse_bridge != NULL && fixture->service_bridge != NULL,
            "failed to create paired Bridge endpoints");
    ((bridge_tstate_t *) tunnelGetState(fixture->reverse_bridge))->pair_tun = fixture->service_bridge;
    ((bridge_tstate_t *) tunnelGetState(fixture->service_bridge))->pair_tun = fixture->reverse_bridge;
    tunnelBind(fixture->reverse_bridge, fixture->reverse);
    tunnelBind(fixture->service_bridge, fixture->prev);
    tunnel_t *path[6] = {fixture->reverse_bridge, fixture->reverse};
    size_t    count   = 2;
    if (behavior == kEndpointActivationThroughRelay)
    {
        // Unsolicited input first queues at the relay, before the queued
        // handshake reaches it. The client sees no input at its own slot yet.
        fixture->relay = tunnelCreate(NULL, 0, 0);
        require(fixture->relay != NULL, "failed to create reverse transport relay");
        tunnelBind(fixture->reverse, fixture->relay);
        path[count++] = fixture->relay;
    }
    tunnelBind(path[count - 1], fixture->next);
    path[count++]              = fixture->next;
    path[count++]              = fixture->service_bridge;
    path[count++]              = fixture->prev;
    fixture->chain             = twfChainCreateForWorkers(path, count, false, getWorkersCount());
    reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    reverseclientTunnelOnPrepare(fixture->reverse);
    require(ts->destination_entry == fixture->service_bridge, "client selected the wrong destination branch");
    ts->minimum_unused      = 1;
    ts->handshake_length    = 1;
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
    discard wloopRequestQuiesce(getWorkerLoop(0));
    wloopBeginQuiesce(getWorkerLoop(0));
    tunnelDispatchQuiesce(getWorker(0));
    reverseclientTunnelOnWorkerQuiesce(fixture->reverse, 0, shutdownContext());
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    require(ts->workers[0].refill.retry_timer == NULL, "retry timer survived worker quiescence");
    workerMessagesCleanupPending(getWorker(0));
    wloopQuiesceNormalWork(getWorkerLoop(0));
    tunnelDispatchDrain(getWorker(0));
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
    if (fixture->relay)
        tunnelDestroy(fixture->relay);
    g_fixture = NULL;

    worker_t *worker = getWorker(0);
    workerMessagesCloseAdmission(worker);
    mutexLock(&worker->control_mutex);
    wloop_t *loop            = worker->loop;
    // The scenario had its own loop and a fully drained dispatcher.
    worker->dispatch         = (tunnel_dispatch_t) {0};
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
    require(t->separate_input_lines && ! t->required_input_upstream &&
                t->required_input_downstream == kReverseActivationHeaderSize,
            "ReverseClient must gather only the activation length on its transport");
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

static input_result_t windowHandshake(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t                       *buf = inputTake(input);
    const reverseclient_lstate_t *ls = lineGetState(line, g_fixture->reverse);
    require(next == g_fixture->next && ls->pair && ls->pair->transport_line == line && ls->pair->handshake_submitted,
            "opening window sent a handshake on the wrong leg");
    checkPayload(line, buf);
    return kInputReady;
}

static void testOpeningWindow(bool report_est)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, report_est ? kEndpointEstablish : kEndpointLeaveConnecting);
    fixture.next->fnFinishU             = finishWindowPair;
    fixture.next->fnPayloadU            = windowHandshake;
    reverseclient_tstate_t       *ts    = tunnelGetState(fixture.reverse);
    reverseclient_worker_state_t *state = &ts->workers[0];
    ts->minimum_unused                  = 7;
    state->spare_deadlines              = localIdleTableCreate(getWorkerLoop(0));
    localidletableTestSetNowMS(state->spare_deadlines, 1000);
    reverseclientRefill(fixture.reverse, 0);
    reverseclientRefill(fixture.reverse, 0);
    require(state->refill.connecting_count == 4, "refill duplicated or exceeded its bounded window");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    if (report_est)
    {
        require(state->refill.unused_count == kSpareMaxOpening && fixture.handshake_count == kSpareMaxOpening &&
                    state->refill.connecting_count == ts->minimum_unused - kSpareMaxOpening,
                "concurrent Est replies lost or duplicated reservations");
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        require(state->refill.unused_count == ts->minimum_unused && fixture.handshake_count == ts->minimum_unused &&
                    ! state->refill.connecting_count && fixture.upstream_init_count == ts->minimum_unused,
                "healthy refill missed its target");
    }
    else
    {
        require(state->refill.unused_count == 0 && state->refill.connecting_count == 4 &&
                    fixture.upstream_init_count == 4 && fixture.handshake_count == 4 &&
                    reverseclientOwnedPairCount(fixture.reverse, 0) == 4,
                "ordinary concurrent opens waited for remote Est or escaped the window");
    }
    for (reverseclient_pair_t *pair = state->owned_pairs; pair != NULL; pair = pair->next)
    {
        const uint64_t deadline = localidletableTestGetDeadline(pair->idle_handle);
        require(deadline >= 26500 && deadline <= 35500, "spare deadline outside the 15 percent jitter range");
    }
    quiesceAndDrain(&fixture);
    require(fixture.upstream_abort_count == (report_est ? 7U : 4U) && ! fixture.upstream_finish_count,
            "opening window lost cleanup during drain");
    fixtureTeardown(&fixture);
}

static void testConnectingPairDrain(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    createFirstPair(&fixture);
    require(activeFixtureCount(&fixture) == 1, "connecting pair was not registered");

    quiesceAndDrain(&fixture);
    require(fixture.upstream_abort_count == 1 && ! fixture.upstream_finish_count,
            "connecting drain did not clean up the initialized side once");
    require(! fixture.downstream_finish_count && ! fixture.downstream_abort_count,
            "connecting drain cleaned up an unpublished side");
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, payload);
    settleActivation(&fixture);
    require(fixture.downstream_init_count == 1, "active pair did not publish its downstream side");
    require(activeFixtureCount(&fixture) == 1, "active pair left the owner registry");
    require(fixture.expected_payload == NULL, "ordinary activation payload was lost");
    payload = bufferpoolGetLargeBuffer(getWorkerBufferPool(0));
    sbufSetLength(payload, 7);
    sbufWrite(payload, "prebody", 7);
    fixture.expected_payload = payload;
    tunnelPrevDownstreamPayload(fixture.prev, fixture.downstream_line, payload);
    require(fixture.expected_payload == NULL && fixture.payload_count == 2, "ordinary upstream payload was lost");

    quiesceAndDrain(&fixture);
    require(! fixture.upstream_finish_count && ! fixture.downstream_finish_count && fixture.upstream_abort_count == 1 &&
                fixture.downstream_abort_count == 1,
            "active drain did not clean up both initialized sides exactly once");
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, buf);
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
        tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, fixture.expected_payload);
        fixture.expected_payload = privatePayload();
        tunnelPrevDownstreamPayload(fixture.prev, fixture.downstream_line, fixture.expected_payload);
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
        tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, buf);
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

static input_result_t activateDuringHandshake(tunnel_t *next, line_t *line, input_t *input)
{
    checkCarrierPayload(next, line, inputTake(input));
    require(g_fixture->handshake_count == 1, "nested release sent a duplicate handshake");
    tunnelReleaseInput(g_fixture->next, line, true);
    const uint8_t prefix[] = {0, 0, 0, 4};
    tunnelPrevDownstreamPayload(g_fixture->next, line, activationPart(prefix, sizeof(prefix)));
    return kInputReady;
}

static void testDeferredHandshake(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointPauseDuringInit);
    fixture.next->fnPayloadU = activateDuringHandshake;
    createFirstPair(&fixture);
    require(fixture.handshake_count == 0, "sent handshake while the transport was paused");
    tunnelReleaseInput(fixture.next, fixture.upstream_line, true);
    tunnelReleaseInput(fixture.next, fixture.upstream_line, true);
    require(fixture.handshake_count == 1 && fixture.downstream_init_count == 1 &&
                ! tunnelConsumerPaused(fixture.prev, fixture.downstream_line, false),
            "deferred handshake lost activation or mishandled release");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void blockHandshake(tunnel_t *next, line_t *line)
{
    nextInit(next, line);
    tunnelHoldUpstreamInput(next, line);
}

static void unsolicitedActivation(tunnel_t *next, line_t *line)
{
    nextInit(next, line);
    const uint8_t prefix[] = {0, 0, 0, 4};
    tunnelPrevDownstreamPayload(next, line, activationPart(prefix, sizeof(prefix)));
}

static void testHandshakeGate(bool unsolicited)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, unsolicited ? kEndpointActivationThroughRelay : kEndpointLeaveConnecting);
    fixture.next->fnInitU = unsolicited ? unsolicitedActivation : blockHandshake;
    createFirstPair(&fixture);
    require(! fixture.handshake_count && ! fixture.downstream_init_count,
            "a blocked handshake or unsolicited activation started the session");
    if (unsolicited)
    {
        const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
        require(! ts->workers[0].owned_pairs && ts->workers[0].refill.retry_timer && fixture.upstream_abort_count == 1,
                "activation sent during transport Init bypassed handshake admission");
    }
    else
    {
        require(! tunnelPayloadPending(fixture.upstream_line, true), "closed input accepted a premature handshake");
        tunnelReleaseUpstreamInput(fixture.next, fixture.upstream_line);
        require(fixture.handshake_count == 1, "opening the input did not wake the pending handshake");
    }
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static input_result_t receiveHandshakeOrProbe(tunnel_t *t, line_t *line, input_t *input)
{
    if (inputIsRetry(input))
        return kInputReady;
    if (inputLength(input))
    {
        checkCarrierPayload(t, line, inputTake(input));
        return kInputReady;
    }
    require(! g_fixture->handshake_count, "handshake overtook the transport's earlier work");
    inputDrop(input);
    return kInputBlocked;
}

static void testHandshakePressureAndGate(bool resume_first)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    fixture.next->fnInitU = blockHandshake;
    createFirstPair(&fixture);
    line_t *line = fixture.upstream_line;
    // The transport has a probe to finish as well as a producer hold.
    // Complete the probe explicitly with tunnelResumeInput.
    fixture.next->fnPayloadU = receiveHandshakeOrProbe;
    sbuf_t *probe            = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(probe, 0);
    tunnelUpstreamPayload(fixture.next, line, probe);
    tunnelHoldPressure(fixture.next, line, true);
    require(tunnelInputAwaitingResume(fixture.next, line, true), "transport did not accept the probe");
    if (resume_first)
        tunnelReleaseInput(fixture.next, line, true);
    else
        tunnelResumeInput(fixture.next, line, true);
    require(tunnelRetryPending(fixture.reverse, line, true) && ! fixture.handshake_count &&
                tunnelInputAwaitingResume(fixture.next, line, true) == resume_first,
            "clearing one hold admitted the handshake or lost its wake");
    if (resume_first)
        tunnelResumeInput(fixture.next, line, true);
    else
        tunnelReleaseInput(fixture.next, line, true);
    require(! tunnelRetryPending(fixture.reverse, line, true) && fixture.handshake_count == 1,
            "the last hold failed to release exactly one handshake");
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
        tunnelPrevDownstreamPayload(fixture.next, line, activationPart(prefix, 0));
        require(lineIsAlive(line), "empty input closed paused transport");
        tunnelPrevDownstreamPayload(fixture.next, line, activationPart(prefix, sizeof(prefix)));
    }
    else
    {
        tunnelCloseFrom(fixture.next, line);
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
        tunnelPrevDownstreamEst(fixture.next, fixture.upstream_line);
    }
    else if (behavior == kEndpointEstablish)
    {
        const uint8_t fragment[] = {0, 0};
        tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(fragment, 2));
    }
    expirePair(&fixture);
    const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    require(ts->workers[0].refill.retry_timer != NULL && ts->workers[0].refill.connecting_count == 0 &&
                ts->workers[0].owned_pairs == NULL && fixture.upstream_finish_count == 1,
            "incomplete startup expiry skipped recovery or kept a spare");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testWithdrawnExpiry(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);
    line_t       *transport  = fixture.upstream_line;
    const uint8_t fragment[] = {0, 0};
    lineRef(transport);
    tunnelHoldDownstreamInput(fixture.reverse, transport);
    tunnelPrevDownstreamPayload(fixture.next, transport, activationPart(fragment, sizeof(fragment)));
    tunnelCloseFrom(fixture.next, transport);
    require(lineIsAlive(transport) && fixture.handshake_count == 1 &&
                tunnelReceiverPayloadPending(fixture.reverse, transport, false) &&
                ! tunnelCanSend(fixture.reverse, transport, true),
            "spare did not retain the queued activation ahead of Finish");
    expirePair(&fixture);
    require(! lineIsAlive(transport), "expired spare left a parked activation on the transport");
    lineUnref(transport);
    const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    require(ts->workers[0].refill.retry_timer && ! ts->workers[0].refill.connecting_count &&
                ! ts->workers[0].owned_pairs && ! fixture.downstream_init_count && ! fixture.upstream_finish_count,
            "a withdrawn spare expired as healthy or activated the destination");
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
    require(fixture->upstream_init_count == kSpareMaxOpening && ! fixture->handshake_count,
            "rejected Init sent a handshake or lost a reserved opening");
    require(state->refill.retry_timer == NULL && state->refill.connecting_count == kSpareMaxOpening &&
                reverseclientOwnedPairCount(fixture->reverse, worker->wid) == kSpareMaxOpening,
            "a rejection ran before the end of the worker batch");
    for (reverseclient_pair_t *pair = state->owned_pairs; pair; pair = pair->next)
        require(lineRunnableEventCount(pair->transport_line) != 0, "a rejected spare lost its queued Finish");
    ++*(unsigned *) arg2;
}

static void testHandshakeRefusal(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointRefuseAfterHandshake);
    reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    ts->minimum_unused         = kSpareMaxOpening;
    reverseclientRefill(fixture.reverse, 0);
    discard                             wloopProcessEvents(getWorkerLoop(0), 0);
    const reverseclient_worker_state_t *state = &ts->workers[0];
    require(fixture.handshake_count == kSpareMaxOpening && state->refill.connecting_count == 0 &&
                state->owned_pairs == NULL && state->refill.retry_timer != NULL,
            "immediate handshake rejection did not settle the opening window");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void initWithQueuedEst(tunnel_t *next, line_t *line)
{
    // Put the final Init outcome past the worker allowance.
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(next, line);
    nextInit(next, line);
}

static void testQueuedHandshakeExpiry(void)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.next->fnInitU = initWithQueuedEst;
    createFirstPair(&fixture);
    const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    require(! fixture.handshake_count && ts->workers[0].refill.unused_count == 1 &&
                tunnelReceiverPayloadPending(fixture.next, fixture.upstream_line, true),
            "a transport Est did not leave its handshake queued past the yield");
    expirePair(&fixture);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(! fixture.handshake_count && ! ts->workers[0].owned_pairs && ts->workers[0].refill.retry_timer &&
                fixture.upstream_abort_count == 1,
            "a handshake still queued at expiry escaped retirement or bypassed recovery");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testPendingRejection(bool quiesce)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointRefuse);
    reverseclient_tstate_t       *ts    = tunnelGetState(fixture.reverse);
    reverseclient_worker_state_t *state = &ts->workers[0];
    ts->minimum_unused                  = kSpareMaxOpening;
    fixture.next->fnInitU               = initWithQueuedEst;
    reverseclientRefill(fixture.reverse, 0);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(state->refill.connecting_count == kSpareMaxOpening && state->refill.retry_timer == NULL &&
                reverseclientOwnedPairCount(fixture.reverse, 0) == kSpareMaxOpening,
            "pending Finish lost an opening or started a retry");
    reverseclientRefill(fixture.reverse, 0);
    require(state->refill.connecting_count == kSpareMaxOpening, "refill duplicated pending reservations");
    if (quiesce)
        reverseclientTunnelOnWorkerQuiesce(fixture.reverse, 0, shutdownContext());
    for (unsigned i = 0; i < kSpareMaxOpening && state->owned_pairs; ++i)
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(state->refill.connecting_count == 0 && state->owned_pairs == NULL &&
                fixture.upstream_init_count == kSpareMaxOpening && ! fixture.handshake_count &&
                (state->refill.retry_timer != NULL) == ! quiesce,
            "queued rejection lost cleanup, started another batch or failed to settle retry");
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
    require(state->refill.connecting_count == kSpareMaxOpening, "refill failed to reserve the opening window");
    unsigned observations = 0;
    require(sendWorkerMessageForceQueueWithCleanup(0, checkRecoveryBatch, NULL, &fixture, &observations, NULL) ==
                kWorkerMessageSubmitAccepted,
            "could not queue observer behind the open reservations");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(observations == 1 && fixture.handshake_count == 0 &&
                masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 0,
            "rejection lost the worker observation, sent a handshake or leaked a reservation");
    // The failed batch shares one timer. Every subsequent failure costs a full trial.
    const uint32_t bases[] = {500, 1000, 2000, 4000, 8000, 16000, 30000, 30000};
    for (size_t i = 0; i < ARRAY_SIZE(bases); ++i)
    {
        wtimer_t *timer = state->refill.retry_timer;
        require(timer != NULL && timer->exact_deadline && state->refill.connecting_count == 0 &&
                    state->owned_pairs == NULL && fixture.upstream_init_count == i + kSpareMaxOpening,
                "failed open bypassed delayed recovery or retained a line");
        const uint32_t delay = ((wtimeout_t *) timer)->timeout;
        require(delay >= bases[i] - bases[i] / 4 && delay <= bases[i] + bases[i] / 4,
                "retry outside jittered exponential range");
        reverseclientRefill(fixture.reverse, 0);
        require(state->refill.retry_timer == timer && state->refill.connecting_count == 0,
                "refill replaced or bypassed an outstanding timer");
        if (i + 1 == ARRAY_SIZE(bases))
            fixture.behavior = kEndpointEstablish;
        wtimerTestMakePendingOneShot(timer);
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    }
    require(state->refill.unused_count == 1 && state->refill.connecting_count == 0 && state->refill.retry_timer != NULL,
            "Est alone reset recovery or started concurrent trials");
    if (expire)
    {
        expirePair(&fixture);
    }
    else
    {
        wtimerTestMakePendingOneShot(state->refill.retry_timer);
        const uint8_t prefix[] = {0, 0, 0, 4};
        tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(prefix, sizeof(prefix)));
    }
    require(state->refill.retry_timer == NULL && state->refill.retry_base_ms == 0 &&
                state->refill.connecting_count == 4,
            "healthy retirement or activation did not restore normal opening");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void resumeDuringDestinationInit(line_t *line)
{
    require(line == g_fixture->downstream_line, "destination Init used the wrong line");
    tunnelReleaseInput(g_fixture->next, g_fixture->upstream_line, true);
}

static void payloadAfterHeldInit(line_t *line)
{
    require(line == g_fixture->downstream_line && g_fixture->downstream_init_returned &&
                g_fixture->delivered_buffers == 0,
            "unexpected order of destination Init and initial body");
    tunnelPrevDownstreamPayload(g_fixture->next, g_fixture->upstream_line, activationPart((const uint8_t *) "last", 4));
}

static void closeAfterHeldInit(line_t *line)
{
    payloadAfterHeldInit(line);
    discard wloopRequestQuiesce(getWorkerLoop(lineGetWID(line)));
    tunnelCloseFrom(g_fixture->prev, line);
}

typedef enum startup_pause_case_e
{
    kStartupHoldThroughInit,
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
    tunnelHoldPressure(fixture.next, fixture.upstream_line, true);
    tunnelHoldPressure(fixture.next, fixture.upstream_line, true);
    require(! fixture.downstream_init_count, "hold reached the destination before Init");
    if (mode == kStartupPauseCancelBeforeInit)
        tunnelReleaseInput(fixture.next, fixture.upstream_line, true);
    else if (mode == kStartupPauseCancelDuringInit)
        fixture.during_downstream_init = resumeDuringDestinationInit;
    else
        fixture.after_held_init = mode == kStartupPauseClose ? closeAfterHeldInit : payloadAfterHeldInit;
    require(! fixture.downstream_init_count, "release reached the destination before Init");

    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    settleActivation(&fixture);
    if (mode == kStartupPauseClose)
    {
        require(fixture.held_at_init && fixture.delivered_buffers == 0 && activeFixtureCount(&fixture) == 0 &&
                    masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == (fixture.replacement ? 2 : 0) &&
                    fixture.upstream_finish_count == 1 && fixture.downstream_finish_count == 0,
                "Finish after a held Init leaked retained input, owned lines or reflected Finish");
    }
    else
    {
        const bool replay = mode == kStartupHoldThroughInit;
        require(fixture.held_at_init == (mode != kStartupPauseCancelBeforeInit) &&
                    tunnelConsumerPaused(fixture.prev, fixture.downstream_line, false) == replay &&
                    fixture.application_length == (replay ? 12U : 8U) &&
                    memcmp(fixture.application, "headtaillast", fixture.application_length) == 0,
                "startup lost the current hold or reordered admitted application data");
        fixture.after_held_init = NULL;
        require(! tunnelConsumerPaused(fixture.next, fixture.upstream_line, false),
                "startup FIFO retained its source hold");
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelHoldPressure(fixture.next, fixture.upstream_line, true);
            tunnelHoldPressure(fixture.prev, fixture.downstream_line, true);
        }
        require(tunnelConsumerPaused(fixture.next, fixture.upstream_line, false) &&
                    tunnelConsumerPaused(fixture.prev, fixture.downstream_line, false),
                "a hold missed its paired source");
        tunnelReleaseUpstreamInput(fixture.next, fixture.upstream_line);
        require(tunnelConsumerPaused(fixture.next, fixture.upstream_line, false) &&
                    ! tunnelConsumerPaused(fixture.prev, fixture.downstream_line, false),
                "one release cleared the opposite hold");
        tunnelReleaseUpstreamInput(fixture.prev, fixture.downstream_line);
        settleActivation(&fixture);
        require(! tunnelConsumerPaused(fixture.next, fixture.upstream_line, false),
                "a repeated hold needed two releases");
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
        tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, 2));
        require(currentPair(&fixture)->phase == kReverseClientPairConnecting && state->refill.connecting_count == 1 &&
                    state->refill.unused_count == 0 && fixture.downstream_init_count == 0,
                "partial activation changed connection accounting or opened the destination");
        tunnelPrevDownstreamEst(fixture.next, fixture.upstream_line);
        tunnelPrevDownstreamEst(fixture.next, fixture.upstream_line);
        require(state->refill.connecting_count == 0 && state->refill.unused_count == 1,
                "repeated Est changed unused connection accounting");
        offset = 2;
    }
    tunnelPrevDownstreamPayload(
        fixture.next, fixture.upstream_line, activationPart(bytes + offset, sizeof(bytes) - offset));
    settleActivation(&fixture);
    require(currentPair(&fixture)->phase == kReverseClientPairActive && fixture.downstream_init_count == 1 &&
                fixture.application_length == 4 && memcmp(fixture.application, "head", 4) == 0,
            "activation depended on Est or lost its coalesced application body");
    tunnelPrevDownstreamEst(fixture.next, fixture.upstream_line);
    tunnelPrevDownstreamEst(fixture.next, fixture.upstream_line);
    require(currentPair(&fixture)->phase == kReverseClientPairActive && state->refill.connecting_count == 1 &&
                state->refill.unused_count == 0 && atomicLoadU32Relaxed(&ts->active_pairs) == 1 &&
                activeFixtureCount(&fixture) == 1 && fixture.handshake_count == 1 && fixture.downstream_init_count == 1,
            "late/repeated Est repeated protocol work or changed active/replacement connection accounting");
    quiesceAndDrain(&fixture);
    require(state->refill.connecting_count == 0 && state->refill.unused_count == 0 &&
                atomicLoadU32Relaxed(&ts->active_pairs) == 0,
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
        tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes + offset, count));
        offset += count;
        require(fixture.downstream_init_count == (offset == size ? 1U : 0U),
                "destination opened before activation completed");
        if (offset < kReverseActivationHeaderSize)
            tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, 0));
        require(tunnelInputBytes(fixture.reverse, fixture.upstream_line, false) ==
                    (offset < kReverseActivationHeaderSize ? offset : 0U),
                "WW did not own exactly the incomplete header, or retained consumed padding");
    }
    memoryFree(bytes);
    settleActivation(&fixture);
    require(fixture.downstream_init_count == 1 && fixture.payload_count == 0, "padding reached the destination");
    fixture.expected_payload = activationPart((const uint8_t *) "prebody", 7);
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, fixture.expected_payload);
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
    discard wloopRequestQuiesce(getWorkerLoop(0));
    uint8_t header[4];
    reverseActivationWriteSize(header, size);
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(header, truncated ? 3 : 4));
    require(fixture.downstream_init_count == 0, "invalid/incomplete activation opened destination");
    require(activeFixtureCount(&fixture) == (truncated ? 1U : 0U), "invalid activation did not close pair");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static void testActivationEOF(uint32_t delivered)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    createFirstPair(&fixture);
    line_t *transport = fixture.upstream_line;
    lineRef(transport);
    const uint8_t bytes[] = {0, 0, 0, 7, 'a', 'b'};
    tunnelPrevDownstreamPayload(fixture.next, transport, activationPart(bytes, delivered));
    tunnelCloseFrom(fixture.next, transport);
    require(! lineIsAlive(transport) && transport->aborting && ! fixture.downstream_init_count &&
                ! activeFixtureCount(&fixture),
            "truncated activation accepted EOF or started its destination");
    lineUnref(transport);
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    settleActivation(&fixture);
    require(! fixture.delayed_pause && fixture.delivered_buffers == 1 && fixture.application_length == 4 &&
                tunnelConsumerPaused(fixture.next, fixture.upstream_line, false) &&
                ! memcmp(fixture.application, "head", 4),
            "deferred destination hold released older input or the source hold");
    tunnelReleaseInput(fixture.prev, fixture.downstream_line, true);
    settleActivation(&fixture);
    require(fixture.delivered_buffers == 2 && fixture.application_length == 8 &&
                ! tunnelConsumerPaused(fixture.next, fixture.upstream_line, false) &&
                ! memcmp(fixture.application, "headtail", 8),
            "destination release did not finish setup exactly once");
    quiesceAndDrain(&fixture);
    fixtureTeardown(&fixture);
}

static input_result_t holdFirstBody(tunnel_t *prev, line_t *line, input_t *input)
{
    // Let activation submit the initial body before the destination
    // blocks. Its pending tail still belongs to the transport.
    prev->fnPayloadU = prevPayload;
    return twfParkCurrentWrite(&g_fixture->gate, prev, line, true, input);
}

static void testBlockedActivation(bool expire_transport)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_during_init = fixture.capture_application = true;
    createFirstPair(&fixture);
    const uint8_t bytes[] = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(bytes, sizeof(bytes)));
    line_t *destination = fixture.downstream_line;
    fixture.prev->fnPayloadU = holdFirstBody;
    settleActivation(&fixture);
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(destination, fixture.reverse))->pair;
    require(tunnelPayloadPending(destination, true) && ! tunnelDispatchHasRunnableEntries(destination) &&
                tunnelConsumerPaused(fixture.next, fixture.upstream_line, false) && ! fixture.delivered_buffers &&
                bufferqueueGetEntryCount(&pair->activation.pending) == 1,
            "parked initial body advanced activation or released its source");
    // Both wakes belong to one worker batch. Queue the earlier body
    // for replay before checking the transport's expired close.
    wloopEnterOperation();
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
    if (expire_transport)
    {
        // The Bridge has already accepted "head". Recheck the transport
        // deadline before handing off the private "tail".
        line_t *transport = fixture.upstream_line;
        lineRef(transport);
        tunnelHoldDownstreamInput(fixture.reverse, transport);
        tunnelPrevDownstreamPayload(fixture.next, transport, activationPart(bytes + 4, 1));
        tunnelCloseFrom(fixture.next, transport);
        require(lineHasCloseDeadline(transport) && tunnelReceiverPayloadPending(fixture.reverse, transport, false),
                "transport Finish did not park behind input");
        twfSetTimeMS(twfCloseDeadlineMS(transport));
        lineUnref(transport);
    }
#endif
    twfReleasePayload(&fixture.gate);
    wloopLeaveOperation(getWorkerLoop(0));
    if (expire_transport)
    {
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
        twfSetTimeMS(0);
#endif
        require(fixture.delivered_buffers == 1 && fixture.application_length == 4 &&
                    ! memcmp(fixture.application, "head", 4) && fixture.downstream_abort_count == 1,
                "expired transport released its pending tail into the destination");
    }
    else
    {
        // The delivery notification runs on the destination. Replay needs
        // a worker turn where both the destination and transport are idle.
        settleActivation(&fixture);
        require(fixture.delivered_buffers == 2 && fixture.application_length == 8 &&
                    ! tunnelConsumerPaused(fixture.next, fixture.upstream_line, false) &&
                    ! memcmp(fixture.application, "headtail", 8),
                "activation did not continue after delivery became ready");
    }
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

#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
static bool refuse_drain_timer;
wtimer_t   *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay);
wtimer_t   *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay);
wtimer_t   *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay)
{
    if (refuse_drain_timer)
    {
        refuse_drain_timer = false;
        return NULL;
    }
    return __real_wtimerAddDeadline(loop, callback, delay);
}
#endif

static void testTransportFinishDuringActivation(activation_drain_t mode)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointEstablish);
    fixture.nested_during_init = fixture.capture_application = true;
    createFirstPair(&fixture);
    const uint8_t bytes[]   = {0, 0, 0, 4, 'h', 'e', 'a', 'd'};
    line_t       *transport = fixture.upstream_line;
    lineRef(transport);
    tunnelPrevDownstreamPayload(fixture.next, transport, activationPart(bytes, sizeof(bytes)));
    line_t *destination = fixture.downstream_line;
    lineRef(destination);
    tunnelHoldPressure(fixture.prev, destination, true);
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
    refuse_drain_timer = mode == kActivationTimerRefused;
#endif
    tunnelCloseFrom(fixture.next, transport);
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
    require(! refuse_drain_timer, "timer refusal did not reach independent activation drain");
#endif
    twfReleaseObservedLine(transport);
    require(fixture.upstream_finish_count == 0 && ! fixture.delivered_buffers,
            "transport EOF reflected Finish or delivered through destination hold");

    if (mode != kActivationTimerRefused)
    {
        require(lineIsAlive(destination), "source EOF prematurely retired the destination");
        reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(destination, fixture.reverse))->pair;
        require(pair && ! pair->transport_line && pair->drain.timer,
                "drain retained a departed source or lacked a timer");
        const uint64_t deadline = pair->drain.deadline_ms;
        tunnelHoldPressure(fixture.prev, destination, true);
        require(pair->drain.deadline_ms == deadline, "repeat hold extended activation drain");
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
            tunnelCloseFrom(fixture.prev, destination);
        else
        {
            tunnelReleaseInput(fixture.prev, destination, true);
            settleActivation(&fixture);
        }
    }

    require(fixture.downstream_finish_count == (mode == kActivationResume) &&
                fixture.downstream_abort_count ==
                    (mode == kActivationExpired || mode == kActivationTimerRefused || mode == kActivationStop),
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, buf);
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
    discard wloopRequestQuiesce(getWorkerLoop(0));
    tunnelCloseFrom(fixture.next, fixture.upstream_line);
    require(activeFixtureCount(&fixture) == 0, "adjacent Finish retained the pair");
    quiesceAndDrain(&fixture);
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.upstream_line, activationPart(activation, sizeof(activation)));
    require(fixture.downstream_init_count == 1, "activation did not initialize the destination");
    lineRef(fixture.upstream_line);
    lineRef(fixture.downstream_line);
    if (from_destination)
        tunnelCloseFrom(fixture.prev, fixture.downstream_line);
    else
        tunnelCloseFrom(fixture.next, fixture.upstream_line);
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
    require(fixture.upstream_abort_count == 1 && ! fixture.upstream_finish_count,
            "due spare did not close exactly once during worker drain");
    fixtureTeardown(&fixture);
}

static void expectNoPairWork(reverseclient_fixture_t *fixture)
{
    const reverseclient_tstate_t *ts = tunnelGetState(fixture->reverse);
    require(ts->workers[0].refill.connecting_count == 0 && ts->workers[0].refill.unused_count == 0 &&
                ! ts->workers[0].refill.retry_timer && reverseclientOwnedPairCount(fixture->reverse, 0) == 0 &&
                ts->workers[0].spare_deadlines == NULL &&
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
    require(ts->workers[0].refill.connecting_count == 0, "queued initial refill reserved a pair too early");
    reverseclientRefill(fixture.reverse, 0);
    require(ts->workers[0].refill.connecting_count == 1, "queued open did not reserve exactly one pair");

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
        require(ts->workers[0].refill.connecting_count == 1, "dispatch race did not queue a reserved open");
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

static void testWakeRefusal(bool reserved_open)
{
    reverseclient_fixture_t fixture;
    fixtureSetup(&fixture, kEndpointLeaveConnecting);
    require(! applicationShutdownWasRequested(), "earlier shutdown masked a refused wake");
    refuse_next_wake = getWorkerLoop(0);
    if (reserved_open)
        reverseclientRefill(fixture.reverse, 0);
    else
        reverseclientQueueInitialRefill(fixture.reverse, 0);
    require(refuse_next_wake == NULL && reservations_at_refusal == (reserved_open ? 1U : 0U),
            "wrong reservation count before refusing the worker wake");
    require(applicationShutdownWasRequested() &&
                applicationShutdownGetReason() == kApplicationShutdownReasonSubsystemFailure &&
                applicationShutdownGetExitCode() == 1,
            "required wake failure did not reach the application shutdown controller");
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

static input_result_t startupPayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t                  *buf     = inputTake(input);
    reverseclient_fixture_t *fixture = g_fixture;
    const wid_t              wid     = lineGetWID(line);
    require(next == fixture->next && fixture->startup_lines[wid] == line && sbufGetLength(buf) == 1 &&
                sbufReadUI8(buf) == 0x5A,
            "startup did not send the reverse handshake on its owner's line");
    lineReuseBuffer(line, buf);
    atomicStoreExplicit(&fixture->startup_ready[wid], true, memory_order_release);
    return kInputReady;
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

static void drainStartupWorker(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    discard                  arg2;
    discard                  arg3;
    worker_t                *worker  = worker_arg;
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
    fixture.next->fnFinishU  = startupFinish;
    atomic_init(&fixture.other_worker_drained, false);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        atomic_init(&fixture.startup_ready[wid], false);
    }

    reverseclientTunnelOnStart(fixture.reverse);
    const reverseclient_tstate_t *ts = tunnelGetState(fixture.reverse);
    require(ts->workers[0].refill.connecting_count == 0 && ts->workers[1].refill.connecting_count == 0 &&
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

    require(sendWorkerMessageForceQueueWithCleanup(1, drainStartupWorker, NULL, &fixture, NULL, NULL) ==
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
    require(workerWaitForPhase(worker1, kWorkerLifecycleExited, 5000), "worker 1 failed to exit");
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
#ifdef WW_REVERSECLIENT_QUEUE_LINK_WRAP
    // Both wake failures request process shutdown. Isolate the reserved
    // open before starting any threads so each sees a fresh controller.
    const pid_t child = fork();
    require(child >= 0, "could not isolate the reserved open refusal");
    if (child == 0)
    {
        require(wwStartupSucceeded(createGlobalState(init_data)), "failed to create the refusal test state");
        testWakeRefusal(true);
        teardownGlobalState();
        _Exit(0);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "reserved open wake failure did not settle");
#endif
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
    testQueuedHandshakeExpiry();
    testDeferredHandshake();
    testHandshakeGate(false);
    testHandshakeGate(true);
    testHandshakePressureAndGate(false);
    testHandshakePressureAndGate(true);
    testCloseBeforeHandshake(false);
    testCloseBeforeHandshake(true);
    testIncompleteExpiry(kEndpointLeaveConnecting);
    testIncompleteExpiry(kEndpointPauseDuringInit);
    testIncompleteExpiry(kEndpointEstablish);
    testWithdrawnExpiry();
    testRecovery(false);
    testRecovery(true);
    testConnectingPairDrain();
    testActivePairDrain();
    testStartupPause(kStartupHoldThroughInit);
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
    for (uint32_t delivered = 1; delivered <= 6; ++delivered)
        testActivationEOF(delivered);
    testActivationInitOrdering(false);
    testActivationInitOrdering(true);
    testActivationBufferLimit(false, false);
    testActivationBufferLimit(true, false);
    testActivationBufferLimit(true, true);
    testActivationPressure();
    testBlockedActivation(false);
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
    testBlockedActivation(true);
#endif
    for (activation_drain_t mode = kActivationResume; mode <= kActivationStop; ++mode)
        testTransportFinishDuringActivation(mode);
#if defined(WW_REVERSECLIENT_QUEUE_LINK_WRAP)
    testTransportFinishDuringActivation(kActivationTimerRefused);
#endif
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
    testWakeRefusal(false);
#endif

    teardownGlobalState();
    puts("ReverseClient owner drain tests passed");
    return 0;
}
