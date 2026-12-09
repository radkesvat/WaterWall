/*
 * Covers: failed unused spare admission, increasing jittered retry delays,
 * successful handoff/expiry recovery, single-flight retry, queued-open
 * retirement, immediate fallback, refusal and shutdown cancellation.
 * Setup: Real worker, line, idle table, deadline timer and buffer ownership.
 * Healthy open messages are captured; the timer seam dispatches a real
 * pending one-shot without sleeping. A mock transport reports Est or waits.
 * CTest: waterwall.preconnectclient_refill_unit
 */
#include "PreConnectClient/structure.h"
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
    tunnel_t        *prev;
    tunnel_t        *client;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    line_t          *upstream;
    refill_message_t pending[8];
    unsigned         pending_count;
    unsigned         timer_arms;
    uint32_t         retry_delay;
    unsigned         fallback_opens;
    unsigned         opens;
    unsigned         finishes;
    unsigned         delivered;
    bool             establish;
    bool             close_during_take;
    bool             refuse_timer;
    bool             refuse_open;
    bool             close_during_init;
} refill_fixture_t;

static refill_fixture_t *fixture;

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

static preconnectclient_thread_box_t *box(void)
{
    return &state()->threadlocal_pool[0];
}

static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    if (! tunnelIsActiveForLine(fixture->client, l))
    {
        ++fixture->fallback_opens;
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

static void prevEst(tunnel_t *t, line_t *l)
{
    discard t;
    if (fixture->close_during_take)
    {
        preconnectclientTunnelUpStreamFinish(fixture->client, l);
        lineDestroy(l);
    }
}

static void prevFinish(tunnel_t *t, line_t *l)
{
    discard t;
    lineDestroy(l);
}

static void prevPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    fixture->delivered += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
}

static void fixtureSetupWithMinimum(refill_fixture_t *f, uint32_t minimum)
{
    memoryZero(f, sizeof(*f));
    fixture      = f;
    f->establish = true;
    f->prev      = tunnelCreate(NULL, 0, 0);
    f->client    = tunnelCreate(NULL,
                             sizeof(preconnectclient_tstate_t) + sizeof(preconnectclient_thread_box_t),
                             sizeof(preconnectclient_lstate_t));
    f->next      = tunnelCreate(NULL, 0, 0);
    require(f->prev != NULL && f->client != NULL && f->next != NULL, "could not create fixture tunnels");
    f->prev->fnEstD     = prevEst;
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
    atomic_init(&state()->stopping, false);
    state()->minimum_unused    = minimum;
    state()->unused_timeout_ms = kPreConnectClientDefaultUnusedTimeout;
    state()->unused_spares     = idleTableCreate(getWorkerLoop(0));
    require(state()->unused_spares != NULL, "could not create spare expiry table");
    preconnectclientRefill(f->client, 0);
    require(f->pending_count == minimum && box()->retry_timer == NULL, "healthy initial refill was delayed");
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
                idletableTestGetActiveItemCount(state()->unused_spares) == 0,
            "failed spare retained its line, ready slot or timeout");
}

static void fixtureTeardown(void)
{
    refill_fixture_t             *f       = fixture;
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    preconnectclientTunnelOnQuiesceRequest(f->client, context);
    preconnectclientTunnelOnWorkerQuiesce(f->client, 0, context);
    while (f->pending_count != 0)
    {
        refill_message_t msg = popOpen();
        msg.cleanup(msg.args[0], msg.args[1], msg.args[2], kWorkerMessageCancelQuiesced);
    }
    workerMessagesCleanupPending(getWorker(0));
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
                    bufferqueueGetLength(&box()->owned_spares->held) == kPreConnectClientHeldBytes / 2,
                "valid held bytes were not retained");
        sendHeld(kPreConnectClientHeldBytes / 2 + 1U);
        requireRetired();
        require(f.finishes == i + 1U && f.delivered == 0, "held-data refusal duplicated Finish or published bytes");
        requireBackoff(min(i + 1U, (unsigned) kPreConnectClientFailureStreakCap));
    }
    fixtureTeardown();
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
        idle_table_t *table = state()->unused_spares;
        idletableTestSetNowMS(table, idletableTestGetDeadline(box()->ready_head->idle_handle));
        idletableTestRunExpiry(table);
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        requireRetired();
        require(box()->failure_streak == 0 && f.pending_count == 1 && box()->retry_timer == NULL,
                "normal ready expiry did not restore healthy refill");
    }
    else
    {
        sendHeld(4);
        f.close_during_take = close_during_take;
        line_t *d           = lineCreate(tunnelchainGetLinePools(f.chain), 0);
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
    line_t        *d      = lineCreate(tunnelchainGetLinePools(fixture->chain), 0);
    const unsigned before = fixture->fallback_opens;
    preconnectclientTunnelUpStreamInit(fixture->client, d);
    require(! tunnelIsActiveForLine(fixture->client, d) && fixture->fallback_opens == before + 1,
            "a real application miss waited for the retry deadline");
    lineDestroy(d);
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
    f.upstream = box()->owned_spares->u;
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
    line_t *d = lineCreate(tunnelchainGetLinePools(f.chain), 0);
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
    preconnectclientTunnelOnQuiesceRequest(f.client, context);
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

int main(void)
{
    testCaseSet("preconnectclient_refill_test");
    static char            log_off[]         = "OFF";
    ww_construction_data_t init_data         = {0};
    init_data.workers_count                  = 1;
    init_data.ram_profile                    = kRamProfileS1Memory;
    init_data.mtu_size                       = 1500;
    init_data.internal_logger_data.log_level = log_off;
    init_data.core_logger_data.log_level     = log_off;
    init_data.network_logger_data.log_level  = log_off;
    init_data.dns_logger_data.log_level      = log_off;
    require(wwStartupSucceeded(createGlobalState(init_data)), "failed to create refill fixture runtime");

    testRepeatedRefusal();
    testRecovery(true, false);
    testRecovery(false, false);
    testRecovery(false, true);
    testSingleFlightRecovery();
    testRecoveryRefusals();
    testHealthyQueueRefusal();

    worker_t                     *worker0 = getWorker(0);
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    require(workerInstallApplicationQuiesceRequest(worker0, context) != kWorkerQuiesceRequestUnavailable,
            "could not install shutdown context");
    workerPerformQuiesce(worker0, context);
    require(workerRequestDrain(worker0), "could not request worker drain");
    workerPerformDrain(worker0, context);
    require(workerRequestTeardown(worker0), "could not request worker teardown");
    workerPerformTeardown(worker0);
    destroyGlobalState();
    puts("PreConnectClient refill and single-flight retry tests passed");
    return 0;
}
