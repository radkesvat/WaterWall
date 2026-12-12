/*
 * Covers: failed unused spare admission, increasing jittered retry delays,
 * successful handoff/expiry recovery, single-flight retry, queued-open
 * retirement, transport selection, fallback and pinned bypass, fresh opening
 * deadlines, byte and charge refusal, and shutdown cancellation.
 * Est/Pause/Payload handoff reentry closes the exact owned carrier before
 * return, with real owner destruction and no stale spare/backlog access.
 * Setup: Real worker, line, idle table, deadline timer and buffer ownership.
 * Healthy open messages are captured; the timer seam dispatches a real
 * pending one-shot without sleeping. A mock transport reports Est or waits.
 * CTest: waterwall.preconnectclient_refill_unit
 */
#include "PreConnectClient/structure.h"
#include "fixtures/worker_lines.h"
#include "test_assert.h"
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
    unsigned         finishes;
    unsigned         delivered;
    bool             establish;
    bool             close_during_take;
    bool             refuse_timer;
    bool             refuse_open;
    bool             close_during_init;
    unsigned         handoff_close_event;
    unsigned         handoff_est, handoff_pause, handoff_payload, prev_finishes;
    bool             handoff_close_from_carrier;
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

static worker_message_submit_result_e captureOpen(wid_t wid, WorkerMessageCallback callback,
                                                  WorkerMessageCleanupCallback cleanup, void *arg1, void *arg2,
                                                  void *arg3)
{
    require(wid == 0 && currentThreadOwnsWorker(wid), "refill scheduled outside its owner");
    require(fixture->pending_count < ARRAY_SIZE(fixture->pending) && cleanup != NULL,
            "too many queued opens or missing cleanup");
    if (wloopIsQuiescing(getWorkerLoop(wid)))
    {
        cleanup(arg1, arg2, arg3, kWorkerMessageCancelAdmissionClosed);
        return kWorkerMessageSubmitRejectedCleanupRan;
    }
    if (fixture->refuse_open)
    {
        fixture->refuse_open = false;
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
    if (fixture != NULL && arg1 == fixture->client)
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

static preconnectclient_tstate_t *state(void)
{
    return tunnelGetState(fixture->client);
}

static preconnectclient_worker_pool_t *box(void)
{
    return &state()->workers[0];
}

static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    if (! tunnelIsActiveForLine(fixture->client, l))
    {
        ++fixture->bypass_opens;
        fixture->bypass_was_fallback = lineIsFallback(l);
        return;
    }
    fixture->upstream = l;
    ++fixture->opens;
    if (fixture->close_during_init)
    {
        fixture->upstream = NULL;
        preconnectclientTunnelDownStreamFinish(fixture->client, l);
        return;
    }
    if (fixture->establish)
        preconnectclientTunnelDownStreamEst(fixture->client, l);
}

static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    if (l == fixture->upstream)
        fixture->upstream = NULL;
    ++fixture->finishes;
}

static bool closeDuringHandoff(line_t *application, unsigned event)
{
    if (fixture->handoff_close_event != event)
        return false;

    line_t *carrier = fixture->upstream;
    require(carrier != NULL && carrier != application, "handoff did not use independent lines");
    lineRef(carrier);
    if (fixture->handoff_close_from_carrier)
    {
        fixture->upstream = NULL;
        preconnectclientTunnelDownStreamFinish(fixture->client, carrier);
        require(! lineIsAlive(application), "carrier Finish did not synchronously notify the application owner");
    }
    else
    {
        preconnectclientTunnelUpStreamFinish(fixture->client, application);
        require(lineIsAlive(application), "PreConnectClient destroyed its borrowed application");
        lineDestroy(application);
    }
    require(! lineIsAlive(carrier), "handoff close returned with the owned carrier alive");
    lineUnref(carrier);
    return true;
}

static void prevPause(tunnel_t *t, line_t *l)
{
    discard t;
    ++fixture->handoff_pause;
    discard closeDuringHandoff(l, 2);
}

static void prevEst(tunnel_t *t, line_t *l)
{
    discard t;
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp,
            "handoff did not publish TCP before reporting Est");
    ++fixture->handoff_est;
    if (closeDuringHandoff(l, 1))
        return;
    if (fixture->close_during_take)
    {
        preconnectclientTunnelUpStreamFinish(fixture->client, l);
        lineDestroy(l);
    }
}

static void prevFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++fixture->prev_finishes;
    lineDestroy(l);
}

static void prevPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    ++fixture->handoff_payload;
    fixture->delivered += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    discard closeDuringHandoff(l, 3);
}

static void fixtureSetupWithMinimum(refill_fixture_t *f, uint32_t minimum)
{
    memoryZero(f, sizeof(*f));
    twfWorkerEnvSetup(&f->env, 65536, 0);
    fixture      = f;
    f->establish = true;
    f->prev      = tunnelCreate(NULL, 0, 0);
    f->client    = tunnelCreate(NULL,
                             sizeof(preconnectclient_tstate_t) + sizeof(preconnectclient_worker_pool_t),
                             sizeof(preconnectclient_lstate_t));
    f->next      = tunnelCreate(NULL, 0, 0);
    require(f->prev != NULL && f->client != NULL && f->next != NULL, "could not create fixture tunnels");
    f->client->fnInitU  = preconnectclientTunnelUpStreamInit;
    f->prev->fnEstD     = prevEst;
    f->prev->fnPauseD   = prevPause;
    f->prev->fnFinD     = prevFinish;
    f->prev->fnPayloadD = prevPayload;
    f->next->fnInitU    = nextInit;
    f->next->fnFinU     = nextFinish;
    tunnelBind(f->prev, f->client);
    tunnelBind(f->client, f->next);
    f->prev->chain_index          = 0;
    f->client->chain_index        = 1;
    f->next->chain_index          = 2;
    f->chain                      = tunnelchainCreate(1);
    f->chain->sum_line_state_size = f->client->lstate_size;
    f->prev->chain = f->client->chain = f->next->chain = f->chain;
    tunnelchainFinalize(f->chain);
    state()->minimum_unused    = minimum;
    state()->unused_timeout_ms = kPreConnectClientDefaultUnusedTimeout;
    preconnectclientRefill(f->client, 0);
    require(f->pending_count == min(minimum, (uint32_t) kPreConnectClientMaxOpening) && box()->retry_timer == NULL,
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

static void dispatchOpen(void)
{
    refill_message_t msg = popOpen();
    msg.callback(getWorker(0), msg.args[0], msg.args[1], msg.args[2]);
}

static void dispatchRetry(void)
{
    require(box()->retry_timer != NULL && box()->connecting_count == 0,
            "retry overlapped another connecting reservation");
    wtimerTestMakePendingOneShot(box()->retry_timer);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
}

static void runOpen(void)
{
    const unsigned opens = fixture->opens;
    if (box()->retry_timer != NULL)
        dispatchRetry();
    else
        dispatchOpen();
    require(fixture->opens == opens + 1 && fixture->upstream != NULL && box()->owned_spares != NULL,
            "open did not publish its spare");
}

static void sendHeld(uint32_t size)
{
    line_t *l   = fixture->upstream;
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), size, 0);
    memorySet(sbufGetMutablePtr(buf), 'x', size);
    sbufSetLength(buf, size);
    preconnectclientTunnelDownStreamPayload(fixture->client, l, buf);
}

static void requireBackoff(unsigned streak)
{
    uint32_t base = kPreConnectClientRetryBaseMs;
    for (unsigned i = 1; i < streak && base < kPreConnectClientRetryMaxMs; ++i)
        base = min(base * 2U, (uint32_t) kPreConnectClientRetryMaxMs);
    require(box()->failure_streak == streak, "unused-spare failure streak did not accumulate");
    require(box()->retry_timer != NULL && fixture->pending_count == 0 && box()->connecting_count == 0 &&
                fixture->retry_delay >= base - base / 4U && fixture->retry_delay <= base + base / 4U,
            "replacement did not use the expected jittered exponential delay");
}

static void requireRetired(void)
{
    require(fixture->upstream == NULL && box()->owned_spares == NULL && box()->ready_count == 0 &&
                masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == 0 &&
                (box()->unused_spares == NULL || localidletableGetItemCount(box()->unused_spares) == 0),
            "failed spare retained its line, ready slot or timeout");
}

static void fixtureTeardown(void)
{
    refill_fixture_t             *f       = fixture;
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    discard                       wloopCloseNormalAdmission(f->env.loop);
    wloopBeginQuiesce(f->env.loop);
    preconnectclientTunnelOnWorkerQuiesce(f->client, 0, context);
    while (f->pending_count != 0)
    {
        refill_message_t msg = popOpen();
        msg.cleanup(msg.args[0], msg.args[1], msg.args[2], kWorkerMessageCancelQuiesced);
    }
    wloopQuiesceNormalWork(f->env.loop);
    preconnectclientTunnelOnWorkerStop(f->client, 0, context);
    requireRetired();
    require(box()->connecting_count == 0 && f->pending_count == 0 && box()->retry_timer == NULL,
            "shutdown retained a retry reservation");
    preconnectclientTunnelOnStop(f->client, context);
    tunnelchainDestroy(f->chain);
    preconnectclientTunnelDestroy(f->client, context);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    fixture = NULL;
    twfWorkerEnvTeardown(&f->env);
}

static void testRepeatedRefusal(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    for (unsigned i = 0; i < kPreConnectClientFailureStreakCap + 2U; ++i)
    {
        f.establish             = i != 0; // also cover overflow before Est
        const unsigned previous = min(i, (unsigned) kPreConnectClientFailureStreakCap);
        runOpen();
        require(box()->failure_streak == previous, "Est erased an outstanding failure streak");
        sendHeld(kPreConnectClientHeldBytes / 2);
        require(f.upstream != NULL &&
                    bufferqueueGetLength(&box()->owned_spares->pending_payloads) == kPreConnectClientHeldBytes / 2,
                "valid held bytes were not retained");
        sendHeld(kPreConnectClientHeldBytes / 2 + 1U);
        requireRetired();
        require(f.finishes == i + 1U && f.delivered == 0, "held-data refusal duplicated Finish or published bytes");
        requireBackoff(min(i + 1U, (unsigned) kPreConnectClientFailureStreakCap));
    }
    fixtureTeardown();
}

static void testHeldChargeRefusal(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    /* A single byte can retain more capacity than the entire queue permits. */
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(f.upstream), kPreConnectClientHeldCharge, 0);
    sbufSetLength(buf, 1);
    sbufWrite(buf, "x", 1);
    require(sbufGetQueueCharge(buf) > kPreConnectClientHeldCharge, "fixture did not exceed the charge limit");
    preconnectclientTunnelDownStreamPayload(f.client, f.upstream, buf);
    requireRetired();
    require(f.finishes == 1 && f.delivered == 0, "charge refusal did not retire the spare exactly once");
    requireBackoff(1);
    fixtureTeardown();
}

static line_t *applicationLine(void)
{
    line_t *l = lineCreate(tunnelchainGetLinePools(fixture->chain), 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    return l;
}

static void closeBypassedApplication(line_t *application)
{
    tunnelNextUpStreamFinish(fixture->prev, application);
    lineDestroy(application);
}

static void testRecovery(bool expire, bool close_during_take)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    sendHeld(kPreConnectClientHeldBytes + 1U);
    requireBackoff(1);
    runOpen();
    require(box()->failure_streak == 1 && box()->ready_count == 1, "Est prematurely ended recovery");
    if (expire)
    {
        local_idle_table_t *table = box()->unused_spares;
        localidletableTestSetNowMS(table, localidletableTestGetDeadline(box()->ready_head->idle_handle));
        localidletableTestRunExpiry(table);
        requireRetired();
        require(box()->failure_streak == 0 && f.pending_count == 1 && box()->retry_timer == NULL,
                "normal ready expiry did not restore healthy refill");
    }
    else
    {
        sendHeld(4);
        f.close_during_take = close_during_take;
        line_t *d           = applicationLine();
        preconnectclientTunnelUpStreamInit(f.client, d);
        if (close_during_take)
        {
            requireRetired();
            require(f.delivered == 0 && f.finishes == 2, "reentrant close did not settle the failed handoff");
            requireBackoff(1);
        }
        else
        {
            require(lineIsAlive(d) && box()->ready_count == 0 && f.delivered == 4, "successful handoff lost held data");
            require(box()->failure_streak == 0 && f.pending_count == 1 && box()->retry_timer == NULL,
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
    require(lineCallWithRef(d, tunnelNextUpStreamInit, fixture->prev), "pool miss closed the application");
    require(! tunnelIsActiveForLine(fixture->client, d) && fixture->bypass_opens == before + 1,
            "a real application miss waited for the retry deadline");
    closeBypassedApplication(d);
}

static void testSingleFlightRecovery(void)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, 4);
    f.establish = false;
    runOpen();
    runOpen();
    require(box()->connecting_count == 4 && f.pending_count == 2, "wrong initial reservation count");

    // Fail one of the two already-started lines while two healthy opens are queued.
    sendHeld(kPreConnectClientHeldBytes + 1U);
    require(box()->failure_streak == 1 && box()->connecting_count == 3 && box()->retry_timer == NULL,
            "recovery started before outstanding opens settled");
    const unsigned opens = f.opens;
    dispatchOpen();
    dispatchOpen();
    require(f.opens == opens && f.pending_count == 0 && box()->connecting_count == 1 && box()->retry_timer == NULL,
            "queued healthy opens escaped recovery");

    // The remaining started connection is allowed to settle, not aborted.
    f.upstream = box()->owned_spares->carrier;
    sendHeld(kPreConnectClientHeldBytes + 1U);
    requireRetired();
    requireBackoff(2);

    wtimer_t      *retry = box()->retry_timer;
    const unsigned arms  = f.timer_arms;
    for (unsigned i = 0; i < 8; ++i)
    {
        preconnectclientRefill(f.client, 0);
        exerciseMiss();
    }
    require(box()->retry_timer == retry && f.timer_arms == arms && f.opens == opens,
            "pool misses duplicated or restarted the pending deadline");

    runOpen();
    require(box()->connecting_count == 1 && box()->retry_timer == NULL,
            "deadline did not transfer to exactly one trial");
    for (unsigned i = 0; i < 8; ++i)
    {
        preconnectclientRefill(f.client, 0);
        exerciseMiss();
    }
    require(f.opens == opens + 1 && f.pending_count == 0 && f.timer_arms == arms && box()->retry_timer == NULL,
            "refill overlapped a connecting trial");

    // A synchronous Est is not proof of recovery; only another delayed trial is allowed.
    preconnectclientTunnelDownStreamEst(f.client, f.upstream);
    require(box()->failure_streak == 2 && box()->ready_count == 1 && box()->connecting_count == 0,
            "Est prematurely left recovery");
    requireBackoff(2);
    require(f.timer_arms == arms + 1, "next trial was not paced");

    // A real take cancels even a pending retry callback and restores healthy filling.
    wtimerTestMakePendingOneShot(box()->retry_timer);
    line_t *d = applicationLine();
    preconnectclientTunnelUpStreamInit(f.client, d);
    require(box()->failure_streak == 0 && box()->retry_timer == NULL && f.pending_count == 4 &&
                box()->connecting_count == 4,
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
    sendHeld(kPreConnectClientHeldBytes + 1U);
    requireRetired();
    require(box()->failure_streak == 1 && box()->retry_timer == NULL && box()->connecting_count == 0,
            "timer refusal retained a reservation");
    exerciseMiss();
    requireBackoff(1);

    // Reentrant Finish in the trial's Init must be able to reserve exactly one new deadline.
    f.close_during_init = true;
    dispatchRetry();
    requireRetired();
    requireBackoff(2);
    f.close_during_init = false;

    // Owner quiescence cancels even an already pending deadline.
    wtimerTestMakePendingOneShot(box()->retry_timer);
    const unsigned                opens   = f.opens;
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    require(wloopCloseNormalAdmission(f.env.loop), "could not close retry admission");
    wloopBeginQuiesce(f.env.loop);
    preconnectclientTunnelOnWorkerQuiesce(f.client, 0, context);
    preconnectclientRefill(f.client, 0);
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(box()->retry_timer == NULL && f.opens == opens, "quiescence allowed a retry to open");
    fixtureTeardown();
}

static void testHealthyQueueRefusal(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    refill_message_t msg = popOpen();
    msg.cleanup(msg.args[0], msg.args[1], msg.args[2], kWorkerMessageCancelEnqueueFailure);
    require(box()->connecting_count == 0, "queued open cleanup retained its reservation");
    f.refuse_open = true;
    preconnectclientRefill(f.client, 0);
    require(box()->connecting_count == 0 && box()->retry_timer == NULL && f.pending_count == 0,
            "refused healthy open retained its reservation");
    exerciseMiss();
    require(f.pending_count == 1 && box()->connecting_count == 1, "healthy refill did not recover after refusal");
    fixtureTeardown();
}

static void testExpiredSelection(bool have_fresh)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, have_fresh ? 2 : 1);
    runOpen();
    const uint64_t deadline = box()->ready_head->idle_handle->expire_at_ms;
    sendHeld(7);
    preconnectclient_spare_t *fresh = NULL;
    if (have_fresh)
    {
        /* Publish a later deadline through the real heap, not by mutating an
         * indexed item's expiry key. Leave the first deadline undispatched. */
        localidletableTestSetNowMS(box()->unused_spares, deadline);
        runOpen();
        fresh = box()->ready_tail;
        require(fresh->idle_handle->expire_at_ms > deadline, "test spare is not fresh");
        sendHeld(4);
    }

    line_t *d   = applicationLine();
    fake_now_us = deadline * 1000U;
    require(lineCallWithRef(d, tunnelNextUpStreamInit, f.prev), "spare expiry closed the application");
    fake_now_us = 0;
    require(lineIsAlive(d) && f.finishes == 1 && box()->ready_count == 0, "expired spare was not retired exactly once");
    require(localidletableGetItemCount(box()->unused_spares) == 0, "expired/taken spare retained an idle item");
    if (have_fresh)
    {
        preconnectclient_lstate_t *ls = lineGetState(d, f.client);
        require(ls->spare == fresh && f.delivered == 4 && f.bypass_opens == 0,
                "expired FIFO head prevented the use of a fresh spare");
    }
    else
    {
        require(! tunnelIsActiveForLine(f.client, d) && f.bypass_opens == 1 && f.delivered == 0,
                "expired spare was handed to an application instead of a normal open");
        closeBypassedApplication(d);
    }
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
    require(box()->ready_count == 1 && f.finishes == 0 && box()->failure_streak == 0,
            "stale loop time expired a spare on immediate Est");
    fixtureTeardown();
}

static void testLateEst(void)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    f.establish = false;
    runOpen();
    fake_now_us = box()->owned_spares->idle_handle->expire_at_ms * 1000U;
    preconnectclientTunnelDownStreamEst(f.client, f.upstream);
    fake_now_us = 0;
    requireRetired();
    requireBackoff(1);
    require(f.finishes == 1, "late Est did not close the timed-out connecting spare");
    fixtureTeardown();
}

static void testHealthyOpeningWindow(void)
{
    refill_fixture_t f;
    fixtureSetupWithMinimum(&f, kPreConnectClientMaxMinimumUnused);
    f.establish = false;
    for (unsigned i = 0; i < kPreConnectClientMaxOpening; ++i)
        dispatchOpen();
    require(f.opens == kPreConnectClientMaxOpening && f.pending_count == 0 &&
                box()->connecting_count == kPreConnectClientMaxOpening,
            "healthy startup exceeded its opening window");
    for (unsigned i = 0; i < 8; ++i)
        exerciseMiss();
    require(f.pending_count == 0 && box()->connecting_count == kPreConnectClientMaxOpening,
            "misses escaped the healthy opening window");

    f.establish = true;
    /* Complete the already-initialized opens, then allow queued healthy
     * replenishments to reach the configured maximum. */
    for (preconnectclient_spare_t *s = box()->owned_spares; s != NULL; s = s->owned_next)
        preconnectclientTunnelDownStreamEst(f.client, s->carrier);
    while (f.pending_count != 0)
    {
        require(box()->connecting_count <= kPreConnectClientMaxOpening, "refill exceeded the opening window");
        dispatchOpen();
    }
    require(box()->ready_count == kPreConnectClientMaxMinimumUnused && box()->connecting_count == 0 &&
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
    require(lineCallWithRef(miss, tunnelNextUpStreamInit, f.prev), "pool miss closed the application");
    require(f.bypass_opens == 1 && ! tunnelIsActiveForLine(f.client, miss) &&
                addresscontextGetTransportOffer(lineGetDestinationAddressContext(miss)) == kAddressContextTransportBoth,
            "pool miss narrowed the offer before the next node could choose");
    closeBypassedApplication(miss);

    runOpen();
    line_t *hit = applicationLine();
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(hit), kAddressContextTransportBoth);
    require(lineCallWithRef(hit, tunnelNextUpStreamInit, f.prev), "pool hit closed the application");
    require(f.handoff_est == 1 && box()->ready_count == 0 && f.bypass_opens == 1,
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
    require(lineCallWithRef(application, tunnelNextUpStreamInit, f.prev), "fallback application closed");
    require(f.bypass_opens == 1 && box()->ready_count == 1 && ! tunnelIsActiveForLine(f.client, application) &&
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
    require(lineCallWithRef(d, tunnelNextUpStreamInit, f.prev), "pinned application closed");
    require(f.bypass_opens == 1 && box()->ready_count == 1 && ! tunnelIsActiveForLine(f.client, d),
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

    require(wloopCloseNormalAdmission(f.env.loop), "could not request stop");
    preconnectclientRefill(f.client, 0);
    require(f.pending_count == pending, "full open window reserved another spare");

    /* A stop request does not revoke work in the owner's final normal turn. */
    dispatchOpen();
    require(f.opens == opens + 1 && box()->connecting_count == pending - 1 && box()->unused_spares != NULL &&
                ! wloopIsQuiescing(f.env.loop),
            "stop request revoked an admitted spare open");

    line_t *d = applicationLine();
    lineRef(d);
    preconnectclientTunnelUpStreamInit(f.client, d);
    require(lineIsAlive(d) && f.bypass_opens == 0 &&
                ((preconnectclient_lstate_t *) lineGetState(d, f.client))->spare != NULL,
            "final normal turn failed to attach an available spare");
    preconnectclientTunnelUpStreamFinish(f.client, d);
    lineDestroy(d);
    lineUnref(d);
    fixtureTeardown();
}

static void receiveDuringHandoff(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    ++fixture->handoff_payload;
    require(sbufGetLength(buf) == fixture->handoff_payload, "reentrant payload overtook an older buffer");
    lineReuseBuffer(l, buf);
    if (fixture->handoff_payload == 1)
    {
        sendHeld(3);
        require(fixture->handoff_payload == 1, "nested payload escaped during replay");
    }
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
    require(lineCallWithRef(application, tunnelNextUpStreamInit, f.prev), "handoff closed the application");
    require(f.handoff_est == 1 && f.handoff_payload == 3, "handoff did not drain all pending input");
    sendHeld(4);
    require(f.handoff_payload == 4, "active connection retained new input after handoff");
    fixtureTeardown();
}

static void testHandoffClose(unsigned event, bool from_carrier)
{
    refill_fixture_t f;
    fixtureSetup(&f);
    runOpen();
    sendHeld(4);
    sendHeld(3);
    preconnectclientTunnelDownStreamPause(f.client, f.upstream);
    f.handoff_close_event        = event;
    f.handoff_close_from_carrier = from_carrier;
    line_t *application          = applicationLine();
    lineRef(application);
    preconnectclientTunnelUpStreamInit(f.client, application);
    require(! lineIsAlive(application), "handoff callback returned with the application still open");
    require(f.handoff_est == 1 && f.handoff_pause == (event >= 2 ? 1U : 0U) &&
                f.handoff_payload == (event == 3 ? 1U : 0U) && f.delivered == (event == 3 ? 4U : 0U),
            "handoff published callbacks or queued bytes after close");
    require(f.prev_finishes == (from_carrier ? 1U : 0U) && f.finishes == (from_carrier ? 0U : 1U),
            "handoff close reflected or duplicated Finish");
    require(((preconnectclient_lstate_t *) lineGetState(application, f.client))->spare == NULL,
            "retired application retained its spare association");
    lineUnref(application);
    requireRetired();
    fixtureTeardown();
}

int main(void)
{
    testCaseSet("preconnectclient_refill_test");
    require(globalstateInitializeSecureRandom() && frandGlobalInit(), "failed to initialize fixture random source");
    frandInit();

    testRepeatedRefusal();
    testHeldChargeRefusal();
    testRecovery(true, false);
    testRecovery(false, false);
    testRecovery(false, true);
    testSingleFlightRecovery();
    testRecoveryRefusals();
    testHealthyQueueRefusal();
    testExpiredSelection(false);
    testExpiredSelection(true);
    testLateEst();
    testHealthyOpeningWindow();
    testFlexibleApplication();
    testFallbackApplicationBypass();
    testFreshOpeningDeadline();
    testPinnedApplicationBypass();
    testLateInitAndQueuedOpen(false);
    testLateInitAndQueuedOpen(true);
    testHandoffOrdering();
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
