/*
 * Covers: failed unused spare admission, increasing jittered retry delays,
 * successful handoff/expiry recovery and shutdown cancellation.
 * Setup: Real worker, line, idle table and buffer ownership; a mock transport
 * reports Est without a socket. Only the pool's open-message submissions are
 * captured so the test can execute retries and inspect their delays without
 * sleeping or depending on scheduling jitter.
 * CTest: waterwall.preconnectclient_refill_unit
 */
#include "PreConnectClient/structure.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

typedef struct refill_message_s
{
    WorkerMessageCallback        callback;
    WorkerMessageCleanupCallback cleanup;
    void                        *args[3];
    uint32_t                     delay;
} refill_message_t;

typedef struct refill_fixture_s
{
    tunnel_t        *prev;
    tunnel_t        *client;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
    line_t          *upstream;
    refill_message_t pending;
    unsigned         opens;
    unsigned         finishes;
    unsigned         delivered;
    bool             establish;
    bool             close_during_take;
} refill_fixture_t;

static refill_fixture_t *fixture;

worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __real_sendWorkerMessageTimedWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                        WorkerMessageCleanupCallback cleanup,
                                                                        uint32_t delay, void *arg1, void *arg2,
                                                                        void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageTimedWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                        WorkerMessageCleanupCallback cleanup,
                                                                        uint32_t delay, void *arg1, void *arg2,
                                                                        void *arg3);

static worker_message_submit_result_e captureOpen(wid_t wid, WorkerMessageCallback callback,
                                                  WorkerMessageCleanupCallback cleanup, uint32_t delay, void *arg1,
                                                  void *arg2, void *arg3)
{
    require(wid == 0 && currentThreadOwnsWorker(wid), "refill scheduled outside its owner");
    require(fixture->pending.callback == NULL && cleanup != NULL, "single-slot pool reserved an extra open");
    fixture->pending = (refill_message_t) {callback, cleanup, {arg1, arg2, arg3}, delay};
    return kWorkerMessageSubmitAccepted;
}

worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3)
{
    if (fixture != NULL && arg1 == fixture->client)
        return captureOpen(wid, callback, cleanup, 0, arg1, arg2, arg3);
    return __real_sendWorkerMessageForceQueueWithCleanup(wid, callback, cleanup, arg1, arg2, arg3);
}

worker_message_submit_result_e __wrap_sendWorkerMessageTimedWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                        WorkerMessageCleanupCallback cleanup,
                                                                        uint32_t delay, void *arg1, void *arg2,
                                                                        void *arg3)
{
    if (fixture != NULL && arg1 == fixture->client)
        return captureOpen(wid, callback, cleanup, delay, arg1, arg2, arg3);
    return __real_sendWorkerMessageTimedWithCleanup(wid, callback, cleanup, delay, arg1, arg2, arg3);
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
    require(fixture->upstream == NULL, "unexpected second spare");
    fixture->upstream = l;
    ++fixture->opens;
    if (fixture->establish)
        preconnectclientTunnelDownStreamEst(fixture->client, l);
}

static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == fixture->upstream, "Finish did not reach the initialized transport");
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

static void fixtureSetup(refill_fixture_t *f)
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
    f->chain                      = tunnelchainCreate(1);
    f->chain->sum_line_state_size = f->client->lstate_size;
    f->prev->chain = f->client->chain = f->next->chain = f->chain;
    tunnelchainFinalize(f->chain);
    atomic_init(&state()->stopping, false);
    state()->minimum_unused    = 1;
    state()->unused_timeout_ms = kPreConnectClientDefaultUnusedTimeout;
    state()->unused_spares     = idleTableCreate(getWorkerLoop(0));
    require(state()->unused_spares != NULL, "could not create spare expiry table");
    preconnectclientRefill(f->client, 0);
    require(f->pending.callback != NULL && f->pending.delay == 0, "healthy initial refill was delayed");
}

static void runOpen(void)
{
    refill_message_t msg = fixture->pending;
    require(msg.callback != NULL && box()->connecting_count == 1, "missing open reservation");
    fixture->pending = (refill_message_t) {0};
    msg.callback(getWorker(0), msg.args[0], msg.args[1], msg.args[2]);
    require(fixture->upstream != NULL && box()->owned_spares != NULL, "open did not publish its spare");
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
    require(fixture->pending.callback != NULL && fixture->pending.delay >= base - base / 4U &&
                fixture->pending.delay <= base + base / 4U,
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
    if (f->pending.callback != NULL)
    {
        refill_message_t msg = f->pending;
        f->pending           = (refill_message_t) {0};
        msg.cleanup(msg.args[0], msg.args[1], msg.args[2], kWorkerMessageCancelQuiesced);
    }
    workerMessagesCleanupPending(getWorker(0));
    preconnectclientTunnelOnWorkerStop(f->client, 0, context);
    requireRetired();
    require(box()->connecting_count == 0 && f->pending.callback == NULL, "shutdown retained a retry reservation");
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
        require(box()->failure_streak == 0 && f.pending.callback != NULL && f.pending.delay == 0,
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
            require(box()->failure_streak == 0 && f.pending.callback != NULL && f.pending.delay == 0,
                    "completed take did not restore healthy refill");
        }
    }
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
    puts("PreConnectClient held-data retry tests passed");
    return 0;
}
