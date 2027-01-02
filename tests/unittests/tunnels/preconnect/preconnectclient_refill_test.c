/*
 * Covers: failed unused spare admission, increasing jittered retry delays,
 * successful handoff/expiry recovery, single-flight retry, queued-open
 * retirement, transport selection, fallback and pinned bypass, fresh opening
 * deadlines, byte and charge refusal, and shutdown cancellation.
 * Handoff reentry during Est, a hold or Payload closes the exact owned carrier
 * and settles the pair without stale spare or backlog access.
 * Setup: Real worker, line, idle table, deadline timer and buffer ownership.
 * Startup and reserved open messages are captured. The timer seam dispatches a real
 * pending one-shot without sleeping. A mock transport reports Est or waits.
 * CTest: waterwall.preconnectclient_refill_unit
 */
#include "PreConnectClient/structure.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_lines.h"
#include "test_assert.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

typedef struct refill_message_s
{
    WorkerMessageCallback        callback;
    WorkerMessageCleanupCallback cleanup;
    void                        *args[3];
} refill_message_t;

typedef struct refill_fixture_s
{
    twf_worker_env_t env;
    node_t           client_node;
    tunnel_t        *prev;
    tunnel_t        *client;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    line_t          *upstream;
    refill_message_t pending[8];
    unsigned         pending_count;
    unsigned         timer_arms;
    uint32_t         retry_delay;
    unsigned         bypass_opens;
    bool             bypass_was_fallback;
    unsigned         opens;
    unsigned         finishes, aborts;
    unsigned         delivered, uploads;
    bool             establish;
    bool             close_during_take;
    bool             refuse_timer;
    bool             refuse_open;
    bool             close_during_init;
    unsigned         handoff_close_event;
    unsigned         handoff_est, handoff_payload, prev_finishes;
    bool             handoff_close_from_carrier;
    bool             block_handoff, pause_on_first;
    bool             upload_held_at_est;
    unsigned         direct_payload;
    bool             reenter_direct;
} refill_fixture_t;

static refill_fixture_t  *fixture;
static unsigned long long fake_now_us;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return fake_now_us != 0 ? fake_now_us : __real_getHRTimeUs();
}

worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
wtimer_t                      *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay);
wtimer_t                      *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay);

static preconnectclient_tstate_t *state(void)
{
    return tunnelGetState(fixture->client);
}

static preconnectclient_worker_pool_t *box(void)
{
    return &state()->workers[0];
}

static preconnectclient_spare_t *firstOwned(void)
{
    require(! list_empty(&box()->owned_spares), "expected an owned carrier");
    return list_first_entry(&box()->owned_spares, preconnectclient_spare_t, owned_entry);
}

static preconnectclient_spare_t *firstReady(void)
{
    require(! list_empty(&box()->ready_spares), "expected a ready carrier");
    return list_first_entry(&box()->ready_spares, preconnectclient_spare_t, ready_entry);
}

static spare_refill_t *refill(void)
{
    return &box()->refill;
}

static worker_message_submit_result_e captureOpen(wid_t wid, WorkerMessageCallback callback,
                                                  WorkerMessageCleanupCallback cleanup, void *arg1, void *arg2,
                                                  void *arg3)
{
    require(wid == 0 && currentThreadOwnsWorker(wid), "refill scheduled outside its owner");
    require(fixture->pending_count < ARRAY_SIZE(fixture->pending) && (arg1 == fixture->client || cleanup != NULL),
            "too many queued opens or missing cleanup");
    if (wloopIsQuiescing(getWorkerLoop(wid)))
    {
        if (cleanup)
            cleanup(arg1, arg2, arg3, kWorkerMessageCancelAdmissionClosed);
        return kWorkerMessageSubmitRejectedCleanupRan;
    }
    if (fixture->refuse_open)
    {
        fixture->refuse_open = false;
        if (cleanup)
            cleanup(arg1, arg2, arg3, kWorkerMessageCancelEnqueueFailure);
        return kWorkerMessageSubmitRejectedCleanupRan;
    }
    fixture->pending[fixture->pending_count++] = (refill_message_t) {callback, cleanup, {arg1, arg2, arg3}};
    return kWorkerMessageSubmitAccepted;
}

worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3)
{
    if (fixture != NULL && (arg1 == fixture->client || arg1 == refill()))
        return captureOpen(wid, callback, cleanup, arg1, arg2, arg3);
    return __real_sendWorkerMessageForceQueueWithCleanup(wid, callback, cleanup, arg1, arg2, arg3);
}

wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay)
{
    if (fixture != NULL)
    {
        require(loop == getWorkerLoop(0), "retry timer belongs to the wrong worker");
        ++fixture->timer_arms;
        fixture->retry_delay = delay;
        if (fixture->refuse_timer)
        {
            fixture->refuse_timer = false;
            return NULL;
        }
    }
    return __real_wtimerAddDeadline(loop, callback, delay);
}

static void nextInit(tunnel_t *t, line_t *l)
{
    const preconnectclient_lstate_t *ls = lineGetState(l, fixture->client);
    require(lineCanStartWork(l, fixture->client), "PreConnectClient retired before Init");
    if (l->creator != fixture->client)
    {
        ++fixture->bypass_opens;
        fixture->bypass_was_fallback = lineIsFallback(l);
        if (fixture->reenter_direct)
        {
            sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
            sbufSetLength(buf, 0);
            tunnelHoldPressure(fixture->prev, l, false);
            require(tunnelConsumerPaused(t, l, false), "direct branch missed a held reply");
            tunnelReleaseInput(fixture->prev, l, false);
            tunnelNextUpstreamPayload(fixture->prev, l, buf);
        }
        return;
    }
    require(ls->spare != NULL && ls->spare->carrier == l && ls->spare->application == NULL,
            "spare was not published before Init");
    fixture->upstream = l;
    ++fixture->opens;
    if (fixture->close_during_init)
    {
        fixture->upstream = NULL;
        tunnelCloseFrom(t, l);
        return;
    }
    if (fixture->establish)
        tunnelPrevDownstreamEst(t, l);
}

static void nextCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard t;
    if (reason == kLineCleanupAbort)
    {
        if (l == fixture->upstream)
            fixture->upstream = NULL;
        ++fixture->aborts;
    }
}

static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    if (l == fixture->upstream)
        fixture->upstream = NULL;
    ++fixture->finishes;
}

static void loseCarrier(tunnel_t *t, line_t *carrier)
{
    require(carrier == fixture->upstream, "wrong carrier close");
    fixture->upstream = NULL;
    tunnelCloseFrom(t, carrier);
}

static input_result_t withdrawCarrier(tunnel_t *t, line_t *carrier, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(carrier, buf);
    loseCarrier(t, carrier);
    return kInputReady;
}

static void triggerCarrier(tunnel_t *t, line_t *carrier)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(carrier));
    sbufSetLength(buf, 0);
    tunnelUpstreamPayload(t, carrier, buf);
}

static bool closeDuringHandoff(line_t *application, unsigned event)
{
    if (fixture->handoff_close_event != event)
        return false;

    line_t *carrier = fixture->upstream;
    require(carrier != NULL && carrier != application, "handoff did not use independent lines");
    fixture->handoff_close_event = 0;
    if (fixture->handoff_close_from_carrier)
    {
        triggerCarrier(fixture->next, carrier);
    }
    else
        tunnelCloseFrom(fixture->prev, application);
    require(lineIsAlive(application) && lineIsAlive(carrier), "close interrupted the application callback");
    return true;
}

static void prevEst(tunnel_t *t, line_t *l)
{
    discard t;
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp,
            "handoff did not publish TCP before reporting Est");
    ++fixture->handoff_est;
    fixture->upload_held_at_est = tunnelConsumerPaused(t, l, true);
    if (fixture->block_handoff)
        tunnelHoldDownstreamInput(t, l);
    if (closeDuringHandoff(l, 1))
        return;
    if (fixture->upload_held_at_est && closeDuringHandoff(l, 2))
        return;
    if (fixture->close_during_take)
    {
        tunnelCloseFrom(t, l);
    }
}

static void prevFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(lineIsAlive(l), "retired application received Finish");
    ++fixture->prev_finishes;
}

static input_result_t prevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++fixture->handoff_payload;
    fixture->delivered += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    if (fixture->pause_on_first && fixture->handoff_payload == 1)
        tunnelHoldPressure(t, l, false);
    discard closeDuringHandoff(l, 3);
    return kInputReady;
}

static void fixtureCreate(refill_fixture_t *f, uint32_t minimum)
{
    memoryZero(f, sizeof(*f));
    twfWorkerEnvSetup(&f->env, 65536, 0);
    fixture             = f;
    f->establish        = true;
    f->prev             = tunnelCreate(NULL, 0, 0);
    f->client_node.type = (char *) "PreConnectClient";
    f->client           = preconnectclientTunnelCreate(&f->client_node);
    f->next             = tunnelCreate(NULL, 0, 0);
    require(f->prev != NULL && f->client != NULL && f->next != NULL, "could not create fixture tunnels");
    f->next->fnPayloadU      = withdrawCarrier;
    f->prev->fnEstD          = prevEst;
    f->prev->fnFinishD       = prevFinish;
    f->prev->fnPayloadD      = prevPayload;
    f->next->fnInitU         = nextInit;
    f->next->fnFinishU       = nextFinish;
    f->next->onLineCleanup   = nextCleanup;
    tunnelBind(f->prev, f->client);
    tunnelBind(f->client, f->next);
    tunnel_t *path[]           = {f->prev, f->client, f->next};
    f->chain                   = twfChainCreate(path, ARRAY_SIZE(path), false);
    state()->minimum_unused    = minimum;
    state()->unused_timeout_ms = kPreConnectClientDefaultUnusedTimeout;
}

static void fixtureSetupWithMinimum(refill_fixture_t *f, uint32_t minimum)
{
    fixtureCreate(f, minimum);
    preconnectclientRefill(f->client, 0);
    require(f->pending_count == min(minimum, (uint32_t) kSpareMaxOpening) && refill()->retry_timer == NULL,
            "healthy initial refill exceeded its opening window or was delayed");
}

static void fixtureSetup(refill_fixture_t *f)
{
    fixtureSetupWithMinimum(f, 1);
}

static refill_message_t popOpen(void)
{
    require(fixture->pending_count != 0, "missing queued open");
    refill_message_t msg = fixture->pending[0];
    --fixture->pending_count;
    memoryMove(fixture->pending, fixture->pending + 1, fixture->pending_count * sizeof(fixture->pending[0]));
    return msg;
}

static void runOpenMessage(void *userdata)
{
    discard          userdata;
    refill_message_t msg = popOpen();
    msg.callback(getWorker(0), msg.args[0], msg.args[1], msg.args[2]);
}

static void dispatchOpen(void)
{
    wloopInvokeNormalCallback(fixture->env.loop, runOpenMessage, NULL);
}

static void dispatchRetry(void)
{
    require(refill()->retry_timer != NULL && refill()->connecting_count == 0,
            "retry overlapped another connecting reservation");
    wtimerTestMakePendingOneShot(refill()->retry_timer);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
}

static void runOpen(void)
{
    const unsigned opens = fixture->opens;
    if (refill()->retry_timer != NULL)
        dispatchRetry();
    else
        dispatchOpen();
    require(fixture->opens == opens + 1 && fixture->upstream != NULL && ! list_empty(&box()->owned_spares),
            "open did not publish its spare");
}

static void sendHeld(uint32_t size)
{
    line_t *l   = fixture->upstream;
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), size, 0);
    memorySet(sbufGetMutablePtr(buf), 'x', size);
    sbufSetLength(buf, size);
    tunnelPrevDownstreamPayload(fixture->next, l, buf);
}

static void refuseRetention(void)
{
    // Exhaust this spare's actual directional charge without changing the
    // other retries or waiting for the allocator to fail.
    line_t *carrier = fixture->upstream;
    require(lineTryRebindBudget(fixture->client, carrier, false, NULL, lineInputCost(carrier, false).charge),
            "cannot set the spare's data ceiling");
    sendHeld(1);
}

static void requireBackoff(uint32_t base)
{
    require(refill()->retry_base_ms == base, "wrong base delay after unused spare failure");
    require(refill()->retry_timer != NULL && fixture->pending_count == 0 && refill()->connecting_count == 0 &&
                fixture->retry_delay >= base - base / 4U && fixture->retry_delay <= base + base / 4U,
            "replacement did not use the expected jittered exponential delay");
}

static void requireRetired(void)
{
    require(fixture->upstream == NULL && list_empty(&box()->owned_spares) && list_empty(&box()->ready_spares) &&
                refill()->unused_count == 0 && masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == 0 &&
                (box()->unused_spares == NULL || localidletableGetItemCount(box()->unused_spares) == 0),
            "failed spare retained its line, ready slot or timeout");
}

static void fixtureTeardown(void)
{
    refill_fixture_t *f = fixture;
    discard           wloopRequestQuiesce(f->env.loop);
    wloopBeginQuiesce(f->env.loop);
    tunnelDispatchQuiesce(&f->env.worker);
    preconnectclientTunnelOnWorkerQuiesce(f->client, 0);
    while (f->pending_count != 0)
    {
        refill_message_t msg = popOpen();
        if (msg.cleanup)
            msg.cleanup(msg.args[0], msg.args[1], msg.args[2], kWorkerMessageCancelQuiesced);
    }
    wloopQuiesceNormalWork(f->env.loop);
    tunnelDispatchDrain(&f->env.worker);
    preconnectclientTunnelOnWorkerStop(f->client, 0);
    requireRetired();
    require(refill()->connecting_count == 0 && f->pending_count == 0 && refill()->retry_timer == NULL,
            "shutdown retained a retry reservation");
    preconnectclientTunnelOnStop(f->client);
    twfChainDestroy(f->chain);
    preconnectclientTunnelDestroy(f->client, wwLifecycleProcessShutdown());
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    fixture = NULL;
    twfWorkerEnvTeardown(&f->env);
}

static void testRepeatedRefusal(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    const uint32_t bases[] = {500, 1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000};
    for (unsigned i = 0; i < ARRAY_SIZE(bases); ++i)
    {
        f.establish             = i != 0; // also cover overflow before Est
        const uint32_t previous = i ? bases[i - 1] : 0;
        runOpen();
        require(refill()->retry_base_ms == previous, "Est erased an outstanding retry delay");
        sendHeld((128U << 10));
        require(f.upstream != NULL && tunnelInputBytes(f.client, f.upstream, false) == (128U << 10),
                "valid held bytes were not retained");
        refuseRetention();
        requireRetired();
        require(f.aborts == i + 1U && ! f.finishes && f.delivered == 0,
                "held-data refusal duplicated Finish or published bytes");
        requireBackoff(bases[i]);
    }
    fixtureTeardown();
}

static line_t *applicationLine(void);

static void testLargeGreeting(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    // Compact the first oversized allocation, then deliver a greeting
    // spanning two maximum handoffs and a suffix, without another read.
    line_t *carrier = f.upstream;
    sbuf_t *buf     = bufferpoolGetBestFit(lineGetBufferPool(carrier), 32U << 20, 0);
    sbufSetLength(buf, 1);
    sbufWriteUI8(buf, 'x');
    tunnelPrevDownstreamPayload(f.next, carrier, buf);
    require(tunnelInputBytes(f.client, carrier, false) == 1 &&
                lineInputCost(carrier, false).charge < kLinePayloadLimit &&
                lineDrainableCost(carrier, false).charge == lineInputCost(carrier, false).charge,
            "oversized allocation remained pinned by an unused spare");
    const size_t held = lineInputCost(carrier, false).charge;
    require(lineTryRebindBudget(f.client, carrier, false, NULL, held), "could not limit spare to its greeting");
    sendHeld(0);
    require(f.upstream == carrier && ! refill()->retry_base_ms && lineInputCost(carrier, false).charge == held,
            "an empty arrival consumed space or retired a spare holding a greeting");
    require(lineTryRebindBudget(f.client, carrier, false, NULL, kLinePayloadLimit), "could not restore spare budget");
    sendHeld(2 * kTunnelPayloadHandoffBytes + 1);
    line_t *application = applicationLine();
    tunnelNextUpstreamInit(f.prev, application);
    for (unsigned i = 0; i < 8 && f.delivered < 2 * kTunnelPayloadHandoffBytes + 2; ++i)
        discard wloopProcessEvents(f.env.loop, 0);
    require(f.delivered == 2 * kTunnelPayloadHandoffBytes + 2 && f.handoff_payload == 4 &&
                ! lineInputCost(carrier, false).charge && ! tunnelInputHasItem(f.client, carrier, false),
            "greeting changed size, emitted an empty item or left a retained suffix");
    fixtureTeardown();

    // A large first reply can also arrive after assignment. Its wake is
    // application readiness, even when no further carrier bytes arrive.
    fixtureSetup(&f);
    runOpen();
    carrier     = f.upstream;
    application = applicationLine();
    tunnelNextUpstreamInit(f.prev, application);
    tunnelHoldPressure(f.prev, application, false);
    sendHeld(kTunnelPayloadHandoffBytes + 1U);
    require(! f.delivered && lineDrainableCost(carrier, false).bytes == kTunnelPayloadHandoffBytes + 1U &&
                tunnelInputHeld(f.client, carrier, false),
            "active handoff did not retain the pressured reply");
    tunnelReleaseDownstreamInput(f.prev, application);
    for (unsigned i = 0; i < 4 && f.delivered < kTunnelPayloadHandoffBytes + 1U; ++i)
        discard wloopProcessEvents(f.env.loop, 0);
    require(f.delivered == kTunnelPayloadHandoffBytes + 1U && f.handoff_payload == 2 &&
                ! lineInputCost(carrier, false).charge && ! tunnelInputHeld(f.client, carrier, false),
            "a released active reply lost a piece or its final wake");
    fixtureTeardown();
}

static line_t *applicationLine(void)
{
    line_t *l = lineCreateForTunnel(fixture->prev, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    return l;
}

static void closeBypassedApplication(line_t *application)
{
    tunnelCloseFrom(fixture->prev, application);
}

static void testRecovery(bool expire, bool close_during_take)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    refuseRetention();
    requireBackoff(500);
    runOpen();
    require(refill()->retry_base_ms == 500 && refill()->unused_count == 1, "Est prematurely ended recovery");
    if (expire)
    {
        local_idle_table_t *table = box()->unused_spares;
        localidletableTestSetNowMS(table, localidletableTestGetDeadline(firstReady()->idle_handle));
        localidletableTestRunExpiry(table);
        requireRetired();
        require(refill()->retry_base_ms == 0 && f.pending_count == 1 && refill()->retry_timer == NULL,
                "normal ready expiry did not restore healthy refill");
    }
    else
    {
        sendHeld(4);
        f.close_during_take = close_during_take;
        line_t *d           = applicationLine();
        tunnelNextUpstreamInit(f.prev, d);
        if (close_during_take)
        {
            requireRetired();
            require(f.delivered == 0 && f.finishes == 1 && f.aborts == 1,
                    "owner close lost the carrier or delivered held bytes");
            require(refill()->retry_base_ms == 0 && f.pending_count == 1 && refill()->retry_timer == NULL,
                    "an owner close after accepted Est undid the completed handoff");
        }
        else
        {
            require(lineIsAlive(d) && refill()->unused_count == 0 && f.delivered == 4,
                    "successful handoff lost held data");
            require(refill()->retry_base_ms == 0 && f.pending_count == 1 && refill()->retry_timer == NULL,
                    "completed take did not restore healthy refill");
        }
    }
    fixtureTeardown();
}

/* A normal application miss must never depend on pool recovery. */
static void exerciseMiss(void)
{
    line_t        *d      = applicationLine();
    const unsigned before = fixture->bypass_opens;
    require(lineCallWithRef(d, tunnelNextUpstreamInit, fixture->prev), "pool miss closed the application");
    require(tunnelIsTransparentForLine(fixture->client, d) && fixture->bypass_opens == before + 1,
            "a real application miss waited for the retry deadline");
    closeBypassedApplication(d);
}

static void runOpeningBatch(void *context)
{
    refill_fixture_t *f = context;
    for (unsigned i = 0; i < kSpareMaxOpening; ++i)
        runOpenMessage(NULL);
    require(f->opens == kSpareMaxOpening && refill()->connecting_count == kSpareMaxOpening &&
                refill()->retry_timer == NULL && refill()->unused_count == 0 && f->pending_count == 0,
            "the batch lost or duplicated a reservation before any reply");
}

static void testOpeningBatch(bool refuse, bool establish)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, kSpareMaxOpening);
    f.close_during_init = refuse;
    f.establish         = establish;
    wloopInvokeNormalCallback(f.env.loop, runOpeningBatch, &f);
    if (refuse)
    {
        requireRetired();
        requireBackoff(4000);
        require(f.timer_arms == 1, "one failed batch must arm exactly one retry");
        dispatchRetry();
        requireRetired();
        requireBackoff(8000);
        require(f.opens == kSpareMaxOpening + 1U && f.timer_arms == 2,
                "persistent refusal started more than one trial per retry");
    }
    else if (establish)
    {
        require(refill()->unused_count == kSpareMaxOpening && f.opens == kSpareMaxOpening &&
                    refill()->connecting_count == 0 && f.pending_count == 0,
                "successful opening lost or duplicated capacity");
    }
    fixtureTeardown();
}

static void testSingleFlightRecovery(void)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, 4);
    f.establish = false;
    runOpen();
    runOpen();
    require(refill()->connecting_count == 4 && f.pending_count == 2, "wrong initial reservation count");

    // Fail one of the two already-started lines while two healthy opens are queued.
    refuseRetention();
    require(refill()->retry_base_ms == 500 && refill()->connecting_count == 3 && refill()->retry_timer == NULL,
            "recovery started before outstanding opens settled");
    const unsigned opens = f.opens;
    dispatchOpen();
    dispatchOpen();
    require(f.opens == opens && f.pending_count == 0 && refill()->connecting_count == 1 &&
                refill()->retry_timer == NULL,
            "queued healthy opens escaped recovery");

    // The remaining started connection is allowed to settle, not aborted.
    f.upstream = firstOwned()->carrier;
    refuseRetention();
    requireRetired();
    requireBackoff(1000);

    wtimer_t      *retry = refill()->retry_timer;
    const unsigned arms  = f.timer_arms;
    for (unsigned i = 0; i < 8; ++i)
    {
        preconnectclientRefill(f.client, 0);
        exerciseMiss();
    }
    require(refill()->retry_timer == retry && f.timer_arms == arms && f.opens == opens,
            "pool misses duplicated or restarted the pending deadline");

    runOpen();
    require(refill()->connecting_count == 1 && refill()->retry_timer == NULL,
            "deadline did not transfer to exactly one trial");
    for (unsigned i = 0; i < 8; ++i)
    {
        preconnectclientRefill(f.client, 0);
        exerciseMiss();
    }
    require(f.opens == opens + 1 && f.pending_count == 0 && f.timer_arms == arms && refill()->retry_timer == NULL,
            "refill overlapped a connecting trial");

    // A synchronous Est is not proof of recovery; only another delayed trial is allowed.
    tunnelPrevDownstreamEst(f.next, f.upstream);
    require(refill()->retry_base_ms == 1000 && refill()->unused_count == 1 && refill()->connecting_count == 0,
            "Est prematurely left recovery");
    requireBackoff(1000);
    require(f.timer_arms == arms + 1, "next trial was not paced");

    // A real take cancels even a pending retry callback and restores healthy filling.
    wtimerTestMakePendingOneShot(refill()->retry_timer);
    line_t *d = applicationLine();
    tunnelNextUpstreamInit(f.prev, d);
    require(refill()->retry_base_ms == 0 && refill()->retry_timer == NULL && f.pending_count == 4 &&
                refill()->connecting_count == 4,
            "successful take did not cancel retry and refill normally");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(f.opens == opens + 1 && f.pending_count == 4, "canceled pending retry still ran");
    fixtureTeardown();
}

static void testRecoveryRefusals(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    f.refuse_timer = true;
    refuseRetention();
    requireRetired();
    require(refill()->retry_base_ms == 500 && refill()->retry_timer == NULL && refill()->connecting_count == 0,
            "timer refusal retained a reservation");
    exerciseMiss();
    requireBackoff(500);

    // Reentrant Finish in the trial's Init must be able to reserve exactly one new deadline.
    f.close_during_init = true;
    dispatchRetry();
    requireRetired();
    requireBackoff(1000);
    f.close_during_init = false;

    // Owner quiescence cancels even an already pending deadline.
    wtimerTestMakePendingOneShot(refill()->retry_timer);
    const unsigned opens = f.opens;
    require(wloopRequestQuiesce(f.env.loop), "could not request shutdown");
    wloopBeginQuiesce(f.env.loop);
    tunnelDispatchQuiesce(&f.env.worker);
    preconnectclientTunnelOnWorkerQuiesce(f.client, 0);
    preconnectclientRefill(f.client, 0);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(refill()->retry_timer == NULL && f.opens == opens, "quiescence allowed a retry to open");
    fixtureTeardown();
}

static void testCanceledInitialRefill(void)
{
    refill_fixture_t f;
    fixtureCreate(&f, 1);
    preconnectclientTunnelOnStart(f.client);
    require(f.pending_count == 1 && ! refill()->connecting_count, "queued startup reserved a slot");
    fixtureTeardown();
}

static void testInitialRefill(bool refuse)
{
    refill_fixture_t f;
    fixtureCreate(&f, 1);
    f.refuse_open = refuse;
    preconnectclientTunnelOnStart(f.client);
    require(! f.refuse_open && f.pending_count == (refuse ? 0U : 1U) && refill()->connecting_count == 0 &&
                refill()->retry_timer == NULL && ! f.opens,
            "startup reserved an open before the worker received its refill");
    if (refuse)
        exerciseMiss();
    else
        dispatchOpen();
    require(f.pending_count == 1 && refill()->connecting_count == 1, "worker did not reserve exactly one spare");
    runOpen();
    require(refill()->unused_count == 1, "worker did not establish its spare");
    fixtureTeardown();
}

static void testHealthyQueueRefusal(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    refill_message_t msg = popOpen();
    msg.cleanup(msg.args[0], msg.args[1], msg.args[2], kWorkerMessageCancelEnqueueFailure);
    require(refill()->connecting_count == 0, "queued open cleanup retained its reservation");
    f.refuse_open = true;
    preconnectclientRefill(f.client, 0);
    require(refill()->connecting_count == 0 && refill()->retry_timer == NULL && f.pending_count == 0,
            "refused healthy open retained its reservation");
    exerciseMiss();
    require(f.pending_count == 1 && refill()->connecting_count == 1, "healthy refill did not recover after refusal");
    fixtureTeardown();
}

static void testExpiredSelection(bool have_fresh)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, have_fresh ? 2 : 1);
    runOpen();
    const uint64_t deadline = firstReady()->idle_handle->expire_at_ms;
    sendHeld(7);
    preconnectclient_spare_t *fresh = NULL;
    if (have_fresh)
    {
        /* Publish a later deadline through the real heap, not by mutating an
         * indexed item's expiry key. Leave the first deadline undispatched. */
        localidletableTestSetNowMS(box()->unused_spares, deadline);
        runOpen();
        fresh = ((preconnectclient_lstate_t *) lineGetState(f.upstream, f.client))->spare;
        require(fresh->idle_handle->expire_at_ms > deadline, "test spare is not fresh");
        sendHeld(4);
    }

    line_t *d   = applicationLine();
    fake_now_us = deadline * 1000U;
    require(lineCallWithRef(d, tunnelNextUpstreamInit, f.prev), "spare expiry closed the application");
    fake_now_us = 0;
    require(lineIsAlive(d) && f.finishes == 1 && refill()->unused_count == 0,
            "expired spare was not retired exactly once");
    require(localidletableGetItemCount(box()->unused_spares) == 0, "expired/taken spare retained an idle item");
    if (have_fresh)
    {
        preconnectclient_lstate_t *ls = lineGetState(d, f.client);
        require(ls->spare == fresh && f.delivered == 4 && f.bypass_opens == 0,
                "expired FIFO head prevented the use of a fresh spare");
    }
    else
    {
        require(tunnelIsTransparentForLine(f.client, d) && f.bypass_opens == 1 && f.delivered == 0,
                "expired spare was handed to an application instead of a normal open");
        closeBypassedApplication(d);
    }
    fixtureTeardown();
}

static input_result_t establishThenWithdraw(tunnel_t *next, line_t *carrier, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(carrier, buf);
    tunnelPrevDownstreamEst(next, carrier);
    tunnelCloseFrom(next, carrier);
    return kInputReady;
}

static void testWithdrawnSelection(bool have_fresh, bool parked)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, have_fresh ? 2 : 1);
    f.establish = parked;
    runOpen();
    line_t *old = f.upstream;
    lineRef(old);
    if (parked)
    {
        tunnelHoldDownstreamInput(f.client, old);
        sendHeld(7);
    }

    preconnectclient_spare_t *fresh = NULL;
    if (have_fresh)
    {
        f.establish = true;
        runOpen();
        fresh = ((preconnectclient_lstate_t *) lineGetState(f.upstream, f.client))->spare;
        sendHeld(4);
    }
    else
        f.upstream = NULL;
    line_t *app = applicationLine();
    if (parked)
    {
        tunnelCloseFrom(f.next, old);
        require(tunnelReceiverPayloadPending(f.client, old, false) && ! tunnelDispatchHasRunnableEntries(old) &&
                    ! tunnelCanSend(f.client, old, true) && firstReady()->carrier == old,
                "fixture did not park a closing ready carrier");
    }
    else
    {
        f.next->fnPayloadU = establishThenWithdraw;
        triggerCarrier(f.next, old);
        f.next->fnPayloadU = withdrawCarrier;
    }
    tunnelNextUpstreamInit(f.prev, app);
    require(! lineIsAlive(old) && ! refill()->unused_count && ! localidletableGetItemCount(box()->unused_spares) &&
                refill()->connecting_count == f.pending_count && ! f.prev_finishes,
            "withdrawal leaked a reservation or closed a viable application");
    twfReleaseObservedLine(old);
    if (have_fresh)
        require(((preconnectclient_lstate_t *) lineGetState(app, f.client))->spare == fresh && f.delivered == 4 &&
                    f.handoff_est == 1 && ! f.bypass_opens,
                "withdrawn head prevented fresh spare selection");
    else
    {
        require(tunnelIsTransparentForLine(f.client, app) && f.bypass_opens == 1 && ! f.delivered,
                "withdrawn spare consumed a pool miss");
        requireBackoff(500);
        closeBypassedApplication(app);
    }
    fixtureTeardown();
}

static void testWithdrawnExpiry(bool selection)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    refuseRetention();
    requireBackoff(500);
    runOpen();
    line_t *carrier = f.upstream;
    lineRef(carrier);
    tunnelHoldDownstreamInput(f.client, carrier);
    sendHeld(7);
    loseCarrier(f.next, carrier);
    require(lineIsAlive(carrier) && tunnelReceiverPayloadPending(f.client, carrier, false) &&
                ! tunnelCanSend(f.client, carrier, true) && firstReady()->carrier == carrier,
            "withdrawn spare did not keep its queued greeting ahead of Finish");
    const uint64_t deadline = localidletableTestGetDeadline(firstReady()->idle_handle);
    if (selection)
    {
        fake_now_us = deadline * 1000U;
        exerciseMiss();
        fake_now_us = 0;
    }
    else
    {
        localidletableTestSetNowMS(box()->unused_spares, deadline);
        localidletableTestRunExpiry(box()->unused_spares);
    }
    twfReleaseObservedLine(carrier);
    requireRetired();
    requireBackoff(1000);
    fixtureTeardown();
}

static void testFreshOpeningDeadline(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    /* Creating the table refreshes the loop clock. Simulate a long callback
     * before opening a spare on that existing table. */
    box()->unused_spares       = localIdleTableCreate(f.env.loop);
    state()->unused_timeout_ms = 25;
    fake_now_us                = wloopNowLoopRunTime(f.env.loop) + 35000U;
    dispatchOpen();
    fake_now_us = 0;
    require(refill()->unused_count == 1 && f.finishes == 0 && refill()->retry_base_ms == 0,
            "stale loop time expired a spare on immediate Est");
    fixtureTeardown();
}

static void testLateEst(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    f.establish = false;
    runOpen();
    fake_now_us = firstOwned()->idle_handle->expire_at_ms * 1000U;
    tunnelPrevDownstreamEst(f.next, f.upstream);
    fake_now_us = 0;
    requireRetired();
    requireBackoff(500);
    require(f.finishes == 1, "late Est did not close the timed-out connecting spare");
    fixtureTeardown();
}

static void testReadyOrderAndMixedDrain(void)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, 3);
    f.establish = false;
    runOpen();
    line_t *first = f.upstream;
    runOpen();
    line_t *second = f.upstream;
    sendHeld(7);
    runOpen(); // The newest carrier is still connecting at shutdown.

    // Readiness follows Est order. A repeated Est must leave the oldest ready spare in place.
    tunnelPrevDownstreamEst(f.next, second);
    tunnelPrevDownstreamEst(f.next, first);
    tunnelPrevDownstreamEst(f.next, second);
    require(firstReady()->carrier == second && refill()->unused_count == 2 && refill()->connecting_count == 1,
            "repeated Est changed readiness order or reservation counts");

    line_t *application = applicationLine();
    require(lineCallWithRef(application, tunnelNextUpstreamInit, f.prev), "selection closed the application");
    const preconnectclient_lstate_t *ls = lineGetState(application, f.client);
    require(ls->spare && ls->spare->carrier == second && ls->spare->application == application &&
                ! preconnectclientSpareReady(ls->spare) && firstReady()->carrier == first && f.handoff_est == 1 &&
                f.delivered == 7 && refill()->unused_count == 1,
            "handoff selected the wrong carrier or lost its early greeting");
    tunnelPrevDownstreamEst(f.next, second);
    require(f.handoff_est == 2 && refill()->unused_count == 1, "an active carrier Est rejoined the ready queue");

    fixtureTeardown();
    require(f.aborts == 3 && ! f.finishes, "mixed worker drain did not abort each carrier exactly once");
}

static void testHealthyOpeningWindow(void)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, kPreConnectClientMaxMinimumUnused);
    f.establish = false;
    for (unsigned i = 0; i < kSpareMaxOpening; ++i)
        dispatchOpen();
    require(f.opens == kSpareMaxOpening && f.pending_count == 0 && refill()->connecting_count == kSpareMaxOpening,
            "healthy startup exceeded its opening window");
    for (unsigned i = 0; i < 8; ++i)
        exerciseMiss();
    require(f.pending_count == 0 && refill()->connecting_count == kSpareMaxOpening,
            "misses escaped the healthy opening window");

    f.establish = true;
    /* Complete the already-initialized opens, then allow queued healthy
     * replenishments to reach the configured maximum. */
    struct list_node *node;
    list_for_each(node, &box()->owned_spares)
        tunnelPrevDownstreamEst(f.next, list_entry(node, preconnectclient_spare_t, owned_entry)->carrier);
    while (f.pending_count != 0)
    {
        require(refill()->connecting_count <= kSpareMaxOpening, "refill exceeded the opening window");
        dispatchOpen();
    }
    require(refill()->unused_count == kPreConnectClientMaxMinimumUnused && refill()->connecting_count == 0 &&
                f.opens == kPreConnectClientMaxMinimumUnused,
            "bounded healthy refill did not reach the configured pool size");
    fixtureTeardown();
}

static void testFlexibleApplication(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    line_t *miss = applicationLine();
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(miss), kAddressContextTransportBoth);
    require(lineCallWithRef(miss, tunnelNextUpstreamInit, f.prev), "pool miss closed the application");
    require(f.bypass_opens == 1 && tunnelIsTransparentForLine(f.client, miss) &&
                addresscontextGetTransportOffer(lineGetDestinationAddressContext(miss)) == kAddressContextTransportBoth,
            "pool miss narrowed the offer before the next node could choose");
    closeBypassedApplication(miss);

    runOpen();
    line_t *hit = applicationLine();
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(hit), kAddressContextTransportBoth);
    require(lineCallWithRef(hit, tunnelNextUpstreamInit, f.prev), "pool hit closed the application");
    require(f.handoff_est == 1 && refill()->unused_count == 0 && f.bypass_opens == 1,
            "flexible application did not take its TCP spare");
    fixtureTeardown();
}

static void testFallbackApplicationBypass(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    line_t *application = applicationLine();
    lineMarkFallback(application);
    require(lineCallWithRef(application, tunnelNextUpstreamInit, f.prev), "fallback application closed");
    require(f.bypass_opens == 1 && refill()->unused_count == 1 && tunnelIsTransparentForLine(f.client, application) &&
                f.bypass_was_fallback,
            "fallback application lost its close policy or consumed a spare");
    closeBypassedApplication(application);
    fixtureTeardown();
}

static void testPinnedApplicationBypass(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    line_t            *d    = applicationLine();
    address_context_t *dest = lineGetDestinationAddressContext(d);
    require(addresscontextSetIpAddress(dest, "127.0.0.2"), "could not set the pinned endpoint");
    addresscontextSetPort(dest, 1234);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    addresscontextSetDestinationPinned(dest, true);
    require(lineCallWithRef(d, tunnelNextUpstreamInit, f.prev), "pinned application closed");
    require(f.bypass_opens == 1 && refill()->unused_count == 1 && tunnelIsTransparentForLine(f.client, d),
            "pinned application was attached to a context-free spare");
    require(addresscontextDestinationIsPinned(dest) && dest->port == 1234, "normal open lost its destination pin");
    closeBypassedApplication(d);
    fixtureTeardown();
}

static void testLateInitAndQueuedOpen(bool have_table)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, 2);
    if (have_table)
        runOpen();
    const unsigned opens   = f.opens;
    const unsigned pending = f.pending_count;

    require(wloopRequestQuiesce(f.env.loop), "could not request stop");
    preconnectclientRefill(f.client, 0);
    require(f.pending_count == pending, "full open window reserved another spare");

    /* A stop request does not revoke work in the owner's final normal turn. */
    dispatchOpen();
    require(f.opens == opens + 1 && refill()->connecting_count == pending - 1 && box()->unused_spares != NULL &&
                ! wloopIsQuiescing(f.env.loop),
            "stop request revoked an admitted spare open");

    line_t *d = applicationLine();
    lineRef(d);
    tunnelNextUpstreamInit(f.prev, d);
    require(lineIsAlive(d) && f.bypass_opens == 0 &&
                ((preconnectclient_lstate_t *) lineGetState(d, f.client))->spare != NULL,
            "final normal turn failed to attach an available spare");
    tunnelCloseFrom(f.prev, d);
    twfReleaseObservedLine(d);
    fixtureTeardown();
}

static input_result_t receiveDuringHandoff(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++fixture->handoff_payload;
    require(sbufGetLength(buf) == fixture->handoff_payload, "reentrant payload overtook an older buffer");
    lineReuseBuffer(l, buf);
    if (fixture->handoff_payload == 1)
    {
        sendHeld(3);
        require(fixture->handoff_payload == 1, "nested payload escaped during replay");
    }
    return kInputReady;
}

static void testHandoffOrdering(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    f.prev->fnPayloadD = receiveDuringHandoff;
    runOpen();
    sendHeld(1);
    sendHeld(2);
    line_t *application = applicationLine();
    require(lineCallWithRef(application, tunnelNextUpstreamInit, f.prev), "handoff closed the application");
    require(f.handoff_est == 1 && f.handoff_payload == 3, "handoff did not drain all pending input");
    sendHeld(4);
    require(f.handoff_payload == 4, "active connection retained new input after handoff");
    fixtureTeardown();
}

static void testBlockedHandoff(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    sendHeld(1);
    sendHeld(2);
    f.block_handoff = f.pause_on_first = true;
    line_t *application                = applicationLine();
    tunnelNextUpstreamInit(f.prev, application);
    require(! f.delivered && tunnelConsumerPaused(f.next, f.upstream, false) &&
                ! tunnelPayloadPending(application, false) &&
                tunnelNotifyPending(f.client, application, false, kNotifyWritable) &&
                ! tunnelDispatchHasRunnableEntries(application) && tunnelInputBytes(f.client, f.upstream, false) == 3,
            "blocked owner did not keep the carrier held with both pieces unsent");
    sendHeld(3);
    require(tunnelReceiverPayloadPending(f.client, f.upstream, false), "in-flight input overtook held server data");
    tunnelReleaseDownstreamInput(f.prev, application);
    require(f.delivered == 1 && tunnelConsumerPaused(f.next, f.upstream, false) &&
                tunnelConsumerPaused(f.client, application, false) &&
                ! tunnelConsumerPaused(f.client, f.upstream, true),
            "first handoff's hold did not hold later data");
    tunnelReleaseInput(f.prev, application, false);
    require(f.delivered == 6 && f.handoff_payload == 3 && ! tunnelConsumerPaused(f.next, f.upstream, false),
            "final handoff did not release carrier reads exactly once");
    fixtureTeardown();
}

static input_result_t receiveParkedUpload(tunnel_t *t, line_t *carrier, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(t == fixture->next && carrier == fixture->upstream && ! fixture->finishes && ! fixture->uploads &&
                sbufGetLength(buf) == 2 && memoryEqual(sbufGetRawPtr(buf), "AB", 2),
            "carrier lost or reordered the final upload");
    ++fixture->uploads;
    lineReuseBuffer(carrier, buf);
    return kInputReady;
}

static void testDeferredApplicationEOF(bool carrier_finished)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    f.prev->fnFinishD  = tunnelDeferFinish;
    f.next->fnPayloadU = receiveParkedUpload;
    runOpen();
    sendHeld(1);
    sendHeld(2);
    f.block_handoff     = ! carrier_finished;
    f.pause_on_first    = carrier_finished;
    line_t *application = applicationLine();
    line_t *carrier     = f.upstream;
    lineRef(application);
    lineRef(carrier);
    tunnelNextUpstreamInit(f.prev, application);
    if (carrier_finished)
    {
        loseCarrier(f.next, carrier);
        require(tunnelFinishIsDeferred(f.client, carrier), "carrier failed to retain the paused greeting");
    }
    else
    {
        /* The first two greetings are delivered but unread. The third
         * waits for admission alongside the upload. */
        sendHeld(3);
        tunnelHoldUpstreamInput(f.next, carrier);
        sbuf_t *upload = bufferpoolGetSmallBuffer(lineGetBufferPool(application));
        sbufAppendBytesInPlace(upload, "AB", 2);
        tunnelNextUpstreamPayload(f.prev, application, upload);
        require(tunnelReceiverPayloadPending(f.next, carrier, true) &&
                    tunnelReceiverPayloadPending(f.client, carrier, false) && ! f.delivered,
                "expected both directions to have parked input");
    }
    tunnelCloseAfterInput(f.prev, application, false);
    if (! carrier_finished)
        tunnelReleaseDownstreamInput(f.prev, application);
    require(tunnelFinishIsDeferred(f.prev, application) && f.delivered == carrier_finished &&
                list_empty(&box()->owned_spares) && ! f.aborts && ! f.finishes,
            "obsolete greeting aborted the reader's earlier write or retained the spare");
    if (! carrier_finished)
    {
        require(! tunnelReceiverPayloadPending(f.client, carrier, false) && ! f.uploads,
                "withdrawal retained obsolete input or bypassed upload pressure");
        tunnelReleaseUpstreamInput(f.next, carrier);
    }
    require(! lineIsAlive(carrier) && tunnelFinishIsDeferred(f.prev, application) && f.delivered == carrier_finished &&
                f.uploads == ! carrier_finished && f.finishes == ! carrier_finished && ! f.aborts &&
                ! tunnelPayloadPending(carrier, false),
            "carrier did not settle the surviving output and pressure exactly once");
    tunnelCompleteFinish(f.prev, application);
    twfReleaseObservedLine(application);
    twfReleaseObservedLine(carrier);
    requireRetired();
    fixtureTeardown();
}

static delivery_result_t rejectObsoleteReply(void *context)
{
    discard context;
    require(false, "retired application committed a parked server reply");
    return kDeliveryFailLine;
}

static void settleObsoleteReply(void *context, bool delivered)
{
    unsigned *canceled = context;
    require(! delivered && ++*canceled == 1, "parked server reply escaped or settled twice");
}

static void testOwnerLeavesBlockedHandoff(bool carrier_closed)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    sendHeld(1);
    f.block_handoff     = true;
    line_t *application = applicationLine();
    line_t *carrier     = f.upstream;
    lineRef(application);
    lineRef(carrier);
    tunnelNextUpstreamInit(f.prev, application);
    unsigned                        canceled = 0;
    const tunnel_payload_delivery_t grant    = {
           .context = &canceled, .commit = rejectObsoleteReply, .settle = settleObsoleteReply};
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(carrier));
    sbufSetLength(buf, 1);
    *sbufGetMutablePtr(buf) = 'x';
    require(tunnelSubmitPayload(f.next, carrier, false, buf, NULL, &grant) == kTunnelPayloadQueued &&
                tunnelReceiverPayloadPending(f.client, carrier, false) && ! canceled &&
                tunnelConsumerPaused(f.next, carrier, false),
            "carrier input did not wait behind the server-first handoff");
    if (carrier_closed)
        loseCarrier(f.next, carrier);
    tunnelCloseFrom(f.prev, application);
    require(! lineIsAlive(application) && ! lineIsAlive(carrier) && canceled == 1 && ! f.aborts && ! f.delivered &&
                ! f.prev_finishes && f.finishes == ! carrier_closed,
            "owner departure stranded the carrier behind an obsolete reply or reflected Finish");
    twfReleaseObservedLine(application);
    twfReleaseObservedLine(carrier);
    requireRetired();
    fixtureTeardown();
}

typedef enum handoff_result_e
{
    kHandoffComplete,
    kHandoffCancel,
    kHandoffExpire
} handoff_result_t;

static void testPausedHandoffFinish(handoff_result_t result)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    sendHeld(1);
    sendHeld(2);
    f.pause_on_first    = true;
    line_t *application = applicationLine();
    lineRef(application);
    tunnelNextUpstreamInit(f.prev, application);
    require(f.delivered == 1 && tunnelConsumerPaused(f.next, f.upstream, false),
            "application failed to hold the suffix");
    triggerCarrier(f.next, f.upstream);
    require(lineIsAlive(application) && ! f.prev_finishes && ! f.finishes && f.delivered == 1 &&
                tunnelFinishIsDeferred(f.client, firstOwned()->carrier),
            "carrier Finish passed the retained suffix");
    line_t *carrier = firstOwned()->carrier;
    if (result == kHandoffCancel)
        tunnelHoldDownstreamInput(f.prev, application);
    if (result == kHandoffExpire)
        fake_now_us = twfCloseDeadlineMS(carrier) * 1000U;
    if (result != kHandoffCancel)
        tunnelReleaseInput(f.prev, application, false);
    fake_now_us = 0;
    if (result == kHandoffCancel)
    {
        require(! tunnelPayloadPending(application, false) && tunnelFinishIsDeferred(f.client, carrier) &&
                    tunnelInputBytes(f.client, carrier, false) == 2,
                "parked final handoff released the closing carrier");
        tunnelFailLine(f.client, carrier);
    }
    const bool complete = result == kHandoffComplete;
    require(! lineIsAlive(application) && f.prev_finishes == complete && ! f.finishes &&
                f.delivered == (complete ? 3U : 1U),
            "carrier drain lost a paused suffix, revived a canceled delivery or reflected closure");
    twfReleaseObservedLine(application);
    requireRetired();
    fixtureTeardown();
}

static void testHandoffClose(unsigned event, bool from_carrier)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    sendHeld(4);
    sendHeld(3);
    tunnelHoldPressure(f.next, f.upstream, true);
    f.handoff_close_event        = event;
    f.handoff_close_from_carrier = from_carrier;
    line_t *application          = applicationLine();
    lineRef(application);
    tunnelNextUpstreamInit(f.prev, application);
    require(! lineIsAlive(application), "handoff callback returned with the application still open");
    require(f.handoff_est == 1 && f.upload_held_at_est &&
                f.handoff_payload == (from_carrier ? 2U
                                      : event == 3 ? 1U
                                                   : 0U) &&
                f.delivered == (from_carrier ? 7U
                                : event == 3 ? 4U
                                             : 0U),
            "handoff lost earlier submissions or delivered to a retired owner");
    require(f.prev_finishes == (from_carrier ? 1U : 0U) && f.finishes == (from_carrier ? 0U : 1U),
            "handoff close reflected or duplicated Finish");
    require(((preconnectclient_lstate_t *) lineGetState(application, f.client))->spare == NULL,
            "retired application retained its spare association");
    twfReleaseObservedLine(application);
    requireRetired();
    fixtureTeardown();
}

static input_result_t receiveDirect(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportUdp &&
                sbufGetLength(buf) == 0,
            "direct application lost its offer or empty datagram");
    ++fixture->direct_payload;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void testDirectReentry(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    f.next->fnPayloadU  = receiveDirect;
    f.reenter_direct    = true;
    line_t *application = applicationLine();
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_UDP);
    tunnelNextUpstreamInit(f.prev, application);
    require(f.direct_payload == 1 && ! tunnelConsumerPaused(f.next, application, false) && f.bypass_opens == 1 &&
                refill()->unused_count == 1 && tunnelIsTransparentForLine(f.client, application),
            "direct Init reentry did not settle before transparent handoff");
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(application));
    sbufSetLength(buf, 0);
    tunnelNextUpstreamPayload(f.prev, application, buf);
    require(f.direct_payload == 2, "transparent relay lost an empty datagram");
    closeBypassedApplication(application);
    fixtureTeardown();
}

static input_result_t queueFeedback(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t      *buf   = inputTake(input);
    const size_t count = sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    for (size_t i = 0; i < count; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelHoldPressure(t, l, true);
    tunnelReleaseUpstreamInput(t, l);
    return kInputReady;
}

static void testQueuedFeedback(void)
{
    for (unsigned i = kTunnelDispatchQuantum - 1; i <= kTunnelDispatchQuantum + 1; ++i)
    {
        refill_fixture_t f;
        fixtureSetup(&f);
        runOpen();
        f.next->fnPayloadU = queueFeedback;
        sbuf_t *probe      = bufferpoolGetSmallBuffer(f.env.pool);
        sbufSetLength(probe, i);
        tunnelUpstreamPayload(f.next, f.upstream, probe);
        const bool wait = i > kTunnelDispatchQuantum;
        require(wloopDeferPending(&f.env.worker.dispatch.wake) == wait, "wrong feedback yield");
        line_t *application = applicationLine();
        tunnelNextUpstreamInit(f.prev, application);
        if (wait)
        {
            require(f.bypass_opens == 1 && refill()->unused_count == 1, "took a carrier with older feedback");
            closeBypassedApplication(application);
            discard wloopProcessEvents(f.env.loop, 0);
            application = applicationLine();
            tunnelNextUpstreamInit(f.prev, application);
        }
        require(refill()->unused_count == 0 && ! tunnelConsumerPaused(f.prev, application, true) && f.handoff_est == 1,
                "a transient hold outlived its release or the eligible spare was lost after yield");
        fixtureTeardown();
    }
}

static void closeWithPendingCarrierInput(tunnel_t *t, line_t *application)
{
    line_t *carrier = fixture->upstream;
    tunnelCloseFrom(t, application);
    /* Each event is ahead of the carrier's local close but behind the
     * application Finish that detaches the association. */
    tunnelPrevDownstreamEst(fixture->next, carrier);
    tunnelHoldPressure(fixture->next, carrier, true);
    sendHeld(1);
    tunnelReleaseInput(fixture->next, carrier, true);
    triggerCarrier(fixture->next, carrier);
}

static void testDetachedCarrier(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    f.prev->fnEstD = closeWithPendingCarrierInput;
    line_t *app    = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(app), IP_PROTO_TCP);
    tunnelNextUpstreamInit(f.prev, app);
    require(f.delivered == 0 && f.prev_finishes == 0 && f.finishes == 0,
            "retiring carrier followed a stale association or reflected Finish");
    twfReleaseObservedLine(app);
    requireRetired();
    fixtureTeardown();
}

int main(void)
{
    testCaseSet("preconnectclient_refill_test");
    require(globalstateInitializeSecureRandom() && frandGlobalInit(), "failed to initialize fixture random source");
    frandInit();

    testDirectReentry();
    testQueuedFeedback();
    testDetachedCarrier();
    testRepeatedRefusal();
    testLargeGreeting();
    testRecovery(true, false);
    testRecovery(false, false);
    testRecovery(false, true);
    testSingleFlightRecovery();
    testOpeningBatch(true, false);
    testOpeningBatch(false, true);
    testOpeningBatch(false, false);
    testRecoveryRefusals();
    testCanceledInitialRefill();
    testInitialRefill(false);
    testInitialRefill(true);
    testHealthyQueueRefusal();
    testExpiredSelection(false);
    testExpiredSelection(true);
    for (unsigned fresh = 0; fresh < 2; ++fresh)
    {
        testWithdrawnSelection(fresh, false);
        testWithdrawnSelection(fresh, true);
    }
    testWithdrawnExpiry(true);
    testWithdrawnExpiry(false);
    testLateEst();
    testReadyOrderAndMixedDrain();
    testHealthyOpeningWindow();
    testFlexibleApplication();
    testFallbackApplicationBypass();
    testFreshOpeningDeadline();
    testPinnedApplicationBypass();
    testLateInitAndQueuedOpen(false);
    testLateInitAndQueuedOpen(true);
    testHandoffOrdering();
    testBlockedHandoff();
    testDeferredApplicationEOF(false);
    testDeferredApplicationEOF(true);
    testOwnerLeavesBlockedHandoff(false);
    testOwnerLeavesBlockedHandoff(true);
    testPausedHandoffFinish(kHandoffComplete);
    testPausedHandoffFinish(kHandoffCancel);
    testPausedHandoffFinish(kHandoffExpire);
    for (unsigned event = 1; event <= 3; ++event)
    {
        testHandoffClose(event, false);
        testHandoffClose(event, true);
    }

    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("PreConnectClient refill and single-flight retry tests passed");
    return 0;
}
