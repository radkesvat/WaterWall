/*
 * Covers: speedlimit line failure; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: caseFirstUpstreamScheduleFails, caseFirstDownstreamScheduleFails,
 * caseRescheduleAfterPartialSliceFails, caseFinalResumeTickFails, caseResumeScheduleFails,
 * caseFailureWithSharedCredit
 * Checks: Assertion labels include: the sibling line did not reach the next tunnel; the sibling line was
 * closed even though its timers were fine; the sibling line state was not zeroed; the failing line did
 * not close upstream first, downstream second
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.speedlimit_line_failure_unit
 */
/*
 * SpeedLimit drain-timer failure injection.
 *
 * A drain timer that cannot be created means the queued bytes of that one line can never leave. That is a
 * per-line resource failure: SpeedLimit must recycle everything the line owned, close the line upstream first and
 * downstream second, and leave the process and every other line untouched.
 *
 * The four initial/drain scheduling points and both Resume rearm paths are covered:
 *   1. the first upstream schedule, with every byte still in the queue;
 *   2. the first downstream schedule, same ownership state;
 *   3. a reschedule after a partial slice, with a detached send buffer in flight;
 *   4. the final local-resume tick, with the whole front buffer detached.
 */
#include "SpeedLimit/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "loggers/network_logger.h"

// ---------------------------------------------------------------------------
// wtimerAdd injection
// ---------------------------------------------------------------------------

static uint32_t  g_timer_calls        = 0;
static uint32_t  g_timer_fail_at_call = 0; // 1-based; 0 disables injection
static wtimer_t *g_last_timer         = NULL;
static unsigned  drop_warnings;
static char      drop_message[1024];

static void captureDropWarning(int level, const char *message, int length)
{
    if (level == LOG_LEVEL_WARN && strstr(message, "SpeedLimit") != NULL)
    {
        ++drop_warnings;
        snprintf(drop_message, sizeof(drop_message), "%.*s", length, message);
    }
}

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    ++g_timer_calls;
    if (g_timer_fail_at_call == g_timer_calls)
    {
        return NULL;
    }

    g_last_timer = __real_wtimerAdd(loop, cb, timeout_ms, repeat);
    return g_last_timer;
}

static void timerInjectionReset(uint32_t fail_at_call)
{
    g_timer_calls        = 0;
    g_timer_fail_at_call = fail_at_call;
    g_last_timer         = NULL;
}

// A drain callback clears its own line-state pointer before running, so the timer object itself outlives the
// line state and this test owns it from that point on.
static void releaseOrphanedTimer(void)
{
    if (g_last_timer != NULL)
    {
        weventSetUserData(g_last_timer, NULL);
        wtimerDelete(g_last_timer);
        g_last_timer = NULL;
    }
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

enum
{
    kTestBytesPerSecond   = 16,
    kTestLargeBufferSize  = 8192,
    kTestPayloadLength    = 64,
    kTestSmallPayloadSize = 8
};

typedef struct speedlimit_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *speedlimit;
    tunnel_t        *next;
    line_t          *failed_line;
    line_t          *survivor;
} speedlimit_fixture_t;

static tunnel_t *createSpeedLimitTunnel(void)
{
    tunnel_t *t =
        tunnelCreate(NULL, sizeof(speedlimit_tstate_t) + sizeof(speedlimit_bucket_t), sizeof(speedlimit_lstate_t));
    twfRequire(t != NULL, "failed to create the SpeedLimit tunnel");

    speedlimit_tstate_t *ts = tunnelGetState(t);

    ts->bytes_per_sec         = kTestBytesPerSecond;
    ts->recharge_interval_ms  = kSpeedLimitDefaultTickMs;
    ts->bucket_capacity_units = ts->bytes_per_sec * (uint64_t) kSpeedLimitUnitsPerByte;
    ts->refill_units_per_step = ts->bytes_per_sec * (uint64_t) ts->recharge_interval_ms;
    ts->limit_mode            = kSpeedLimitLimitModePerLine;
    ts->work_mode             = kSpeedLimitWorkModePause;

    atomicLogRateLimiterInitialize(&ts->drop_log_limiter);
    atomicStoreU64Relaxed(&ts->dropped_payloads, 0);
    atomicStoreU64Relaxed(&ts->global_bucket.tokens_units, ts->bucket_capacity_units);
    atomicStoreU64Relaxed(&ts->global_bucket.last_refill_ms, 0);
    ts->worker_buckets[0].tokens_units   = ts->bucket_capacity_units;
    ts->worker_buckets[0].last_refill_ms = 0;

    t->fnInitU    = &speedlimitTunnelUpStreamInit;
    t->fnFinU     = &speedlimitTunnelUpStreamFinish;
    t->fnPayloadU = &speedlimitTunnelUpStreamPayload;
    t->fnPauseU   = &speedlimitTunnelUpStreamPause;
    t->fnResumeU  = &speedlimitTunnelUpStreamResume;

    t->fnFinD     = &speedlimitTunnelDownStreamFinish;
    t->fnPayloadD = &speedlimitTunnelDownStreamPayload;
    t->fnPauseD   = &speedlimitTunnelDownStreamPause;
    t->fnResumeD  = &speedlimitTunnelDownStreamResume;

    return t;
}

static void fixtureSetup(speedlimit_fixture_t *fixture)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev       = twfCreatePrevTunnel(&fixture->trace);
    fixture->speedlimit = createSpeedLimitTunnel();
    fixture->next       = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->speedlimit);
    tunnelBind(fixture->speedlimit, fixture->next);
}

static sbuf_t *makePayload(speedlimit_fixture_t *fixture, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(fixture->env.pool);
    twfRequire(buf != NULL, "failed to allocate a test payload");
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 0x5A, length);
    return buf;
}

/**
 * Empty the line's token bucket so the very next grant request is refused. The event loop never runs in this
 * test, so its cached "now" does not advance and the bucket cannot silently refill.
 */
static void drainLineTokens(speedlimit_fixture_t *fixture, line_t *l)
{
    discard speedlimitPeekAvailableUnits(fixture->speedlimit, l);

    speedlimit_lstate_t *ls        = lineGetState(l, fixture->speedlimit);
    ls->line_bucket.tokens_units   = 0;
    ls->line_bucket.last_refill_ms = wloopNowMS(fixture->env.loop);
}

static void grantLineTokens(speedlimit_fixture_t *fixture, line_t *l, uint32_t bytes)
{
    speedlimit_lstate_t *ls      = lineGetState(l, fixture->speedlimit);
    ls->line_bucket.tokens_units = (uint64_t) bytes * (uint64_t) kSpeedLimitUnitsPerByte;
}

/**
 * A second line must keep working after the first one was closed by the injected failure.
 */
static void requireSiblingLineStillWorks(speedlimit_fixture_t *fixture)
{
    timerInjectionReset(0);

    line_t *sibling = twfLineCreate(fixture->speedlimit->lstate_size);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(sibling), IP_PROTO_TCP);

    const uint32_t before_next_payload = fixture->trace.next_payload;
    const uint32_t before_next_init    = fixture->trace.next_init;
    const uint32_t before_prev_finish  = fixture->trace.prev_finish;

    speedlimitTunnelUpStreamInit(fixture->speedlimit, sibling);
    twfRequireEqualU32(
        fixture->trace.next_init - before_next_init, 1, "the sibling line did not reach the next tunnel");

    // Small enough to pass on the very first grant, so it never needs a drain timer.
    speedlimitTunnelUpStreamPayload(fixture->speedlimit, sibling, makePayload(fixture, 4));
    twfRequireEqualU32(fixture->trace.next_payload - before_next_payload,
                       1,
                       "the sibling line could not forward traffic after the failed line closed");
    twfRequireEqualU32(fixture->trace.prev_finish - before_prev_finish,
                       0,
                       "the sibling line was closed even though its timers were fine");

    speedlimitTunnelUpStreamFinish(fixture->speedlimit, sibling);
    twfRequireLineStateZeroed(sibling, fixture->speedlimit, "the sibling line state was not zeroed");
    twfLineDestroy(sibling);
}

static void fixtureTeardown(speedlimit_fixture_t *fixture)
{
    releaseOrphanedTimer();
    twfRequireNoLeakedBuffers();
    memoryFree(fixture->prev);
    memoryFree(fixture->speedlimit);
    memoryFree(fixture->next);
}

// ---------------------------------------------------------------------------
// cases
// ---------------------------------------------------------------------------

static void caseFirstUpstreamScheduleFails(void)
{
    twfSetCase("first upstream schedule fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t        *l              = twfLineCreate(fixture.speedlimit->lstate_size);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t refc_at_start  = twfLineRefCount(l);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    speedlimitTunnelUpStreamInit(fixture.speedlimit, l);
    drainLineTokens(&fixture, l);

    // The very first schedule of this line is the one that fails.
    timerInjectionReset(1);
    speedlimitTunnelUpStreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestPayloadLength));

    twfRequireEqualText(fixture.trace.seq, "IFf", "the failing line did not close upstream first, downstream second");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a payload escaped after the close decision");
    twfRequireEqualU32(twfRecycleCount() - recycled_start, 1, "the queued payload was not recycled exactly once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequireEqualU32(twfLineRefCount(l), refc_at_start, "the line reference count did not return to its start");

    requireSiblingLineStillWorks(&fixture);

    twfLineDestroy(l);
    fixtureTeardown(&fixture);
}

static void caseFirstDownstreamScheduleFails(void)
{
    twfSetCase("first downstream schedule fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t        *l              = twfLineCreate(fixture.speedlimit->lstate_size);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t refc_at_start  = twfLineRefCount(l);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    speedlimitTunnelUpStreamInit(fixture.speedlimit, l);
    drainLineTokens(&fixture, l);

    timerInjectionReset(1);
    speedlimitTunnelDownStreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestPayloadLength));

    twfRequireEqualText(fixture.trace.seq, "IFf", "the failing line did not close upstream first, downstream second");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "a payload escaped after the close decision");
    twfRequireEqualU32(twfRecycleCount() - recycled_start, 1, "the queued payload was not recycled exactly once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequireEqualU32(twfLineRefCount(l), refc_at_start, "the line reference count did not return to its start");

    requireSiblingLineStillWorks(&fixture);

    twfLineDestroy(l);
    fixtureTeardown(&fixture);
}

static void caseRescheduleAfterPartialSliceFails(void)
{
    twfSetCase("reschedule after a partial slice fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t        *l              = twfLineCreate(fixture.speedlimit->lstate_size);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t refc_at_start  = twfLineRefCount(l);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    speedlimitTunnelUpStreamInit(fixture.speedlimit, l);
    drainLineTokens(&fixture, l);

    // The first schedule succeeds, so the payload is queued and the previous side is paused.
    timerInjectionReset(0);
    speedlimitTunnelUpStreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestPayloadLength));
    twfRequireEqualText(fixture.trace.seq, "Iu", "the queued payload did not pause the previous side");

    speedlimit_lstate_t *ls = lineGetState(l, fixture.speedlimit);
    twfRequire(ls->up.timer != NULL, "the first upstream drain timer was not armed");

    wtimer_t *armed_timer = ls->up.timer;

    // Enough tokens for a slice but not for the whole queued buffer, so the drain detaches a send buffer and then
    // has to arm a follow-up timer, which is the call that fails.
    grantLineTokens(&fixture, l, kTestPayloadLength / 4U);
    timerInjectionReset(1);
    speedlimitUpstreamDrainTimerCallback(armed_timer);

    twfRequireEqualText(fixture.trace.seq, "IuFf", "the failing line did not close upstream first, downstream second");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the detached slice was forwarded after the close decision");
    // one detached slice plus the remainder still sitting in the queue
    twfRequireEqualU32(twfRecycleCount() - recycled_start,
                       2,
                       "the detached slice and the queued remainder were not each recycled once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequireEqualU32(twfLineRefCount(l), refc_at_start, "the line reference count did not return to its start");

    // The callback detached the timer from the line state before the failure, so the test owns it now.
    g_last_timer = armed_timer;

    requireSiblingLineStillWorks(&fixture);

    twfLineDestroy(l);
    fixtureTeardown(&fixture);
}

static void caseFinalResumeTickFails(void)
{
    twfSetCase("final local-resume tick fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t        *l              = twfLineCreate(fixture.speedlimit->lstate_size);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t refc_at_start  = twfLineRefCount(l);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    speedlimitTunnelUpStreamInit(fixture.speedlimit, l);
    drainLineTokens(&fixture, l);

    timerInjectionReset(0);
    speedlimitTunnelUpStreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestSmallPayloadSize));
    twfRequireEqualText(fixture.trace.seq, "Iu", "the queued payload did not pause the previous side");

    speedlimit_lstate_t *ls          = lineGetState(l, fixture.speedlimit);
    wtimer_t            *armed_timer = ls->up.timer;
    twfRequire(armed_timer != NULL, "the first upstream drain timer was not armed");

    // Exactly enough tokens to drain the queue completely, so the only remaining work is the local-resume tick.
    grantLineTokens(&fixture, l, kTestSmallPayloadSize);
    timerInjectionReset(1);
    speedlimitUpstreamDrainTimerCallback(armed_timer);

    twfRequireEqualText(fixture.trace.seq, "IuFf", "the failing line did not close upstream first, downstream second");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the detached buffer was forwarded after the close decision");
    twfRequireEqualU32(
        twfRecycleCount() - recycled_start, 1, "the detached front buffer was not recycled exactly once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequireEqualU32(twfLineRefCount(l), refc_at_start, "the line reference count did not return to its start");

    g_last_timer = armed_timer;

    requireSiblingLineStillWorks(&fixture);

    twfLineDestroy(l);
    fixtureTeardown(&fixture);
}

static void caseResumeScheduleFails(bool upstream)
{
    twfSetCase("consumer Resume cannot arm queued drain");
    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t *l = twfLineCreate(fixture.speedlimit->lstate_size);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    timerInjectionReset(0);
    speedlimitTunnelUpStreamInit(fixture.speedlimit, l);
    drainLineTokens(&fixture, l);
    if (upstream)
        speedlimitTunnelUpStreamPayload(fixture.speedlimit, l, makePayload(&fixture, 8));
    else
        speedlimitTunnelDownStreamPayload(fixture.speedlimit, l, makePayload(&fixture, 8));
    speedlimit_lstate_t *ls      = lineGetState(l, fixture.speedlimit);
    wtimer_t            *pending = upstream ? ls->up.timer : ls->down.timer;
    if (upstream)
    {
        speedlimitTunnelDownStreamPause(fixture.speedlimit, l);
        speedlimitUpstreamDrainTimerCallback(pending);
    }
    else
    {
        speedlimitTunnelUpStreamPause(fixture.speedlimit, l);
        speedlimitDownstreamDrainTimerCallback(pending);
    }
    releaseOrphanedTimer();
    twfRequire(fixture.trace.next_payload == 0 && fixture.trace.prev_payload == 0,
               "paused drain sent payload before Resume failure");
    timerInjectionReset(1);
    if (upstream)
        speedlimitTunnelDownStreamResume(fixture.speedlimit, l);
    else
        speedlimitTunnelUpStreamResume(fixture.speedlimit, l);
    twfRequireEqualText(fixture.trace.seq,
                        upstream ? "IuFf" : "IUFf",
                        "Resume timer failure did not close both directions without releasing source");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "Resume timer failure retained queued state");
    requireSiblingLineStillWorks(&fixture);
    twfLineDestroy(l);
    fixtureTeardown(&fixture);
}

static void checkBorrowerFinish(tunnel_t *t, line_t *line)
{
    speedlimit_fixture_t *fixture = container_of(twfTrace(t), speedlimit_fixture_t, trace);
    twfRequire(line == fixture->failed_line && lineIsAlive(line) && fixture->trace.prev_finish == 0,
               "the failure did not finish the exact borrowed line before notifying its owner");
    twfNextFinish(t, line);
}

static void finishFailedLineOwner(tunnel_t *t, line_t *line)
{
    speedlimit_fixture_t *fixture = container_of(twfTrace(t), speedlimit_fixture_t, trace);
    twfRequire(line == fixture->failed_line && fixture->trace.next_finish == 1,
               "the owner must receive Finish once after the borrower");
    twfRequireLineStateZeroed(line, fixture->speedlimit, "the failure left live limiter state at the owner");
    twfPrevFinish(t, line);
    lineDestroy(line);
}

static void checkSurvivingOutput(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    speedlimit_fixture_t *fixture = container_of(twfTrace(t), speedlimit_fixture_t, trace);
    twfRequire(line == fixture->survivor && ! lineIsAlive(fixture->failed_line),
               "shared credit delivered payload on the wrong line or during the failed line's close");
    twfNextPayload(t, line, buf);
}

static void caseFailureWithSharedCredit(void)
{
    twfSetCase("refused drain discards the failed line's queues and preserves another line using the same credit");
    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);
    speedlimit_tstate_t *settings = tunnelGetState(fixture.speedlimit);
    settings->limit_mode          = kSpeedLimitLimitModePerWorker;
    twf_line_pool_t pool;
    twfLinePoolSetup(&pool, fixture.speedlimit->lstate_size, 4);
    line_t *failed = fixture.failed_line = twfLinePoolCreateLine(&pool);
    line_t *survivor = fixture.survivor = twfLinePoolCreateLine(&pool);
    lineRef(failed);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(failed), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(survivor), IP_PROTO_TCP);
    fixture.next->fnFinU     = checkBorrowerFinish;
    fixture.prev->fnFinD     = finishFailedLineOwner;
    fixture.next->fnPayloadU = checkSurvivingOutput;

    timerInjectionReset(0);
    tunnelNextUpStreamInit(fixture.prev, failed);
    tunnelNextUpStreamInit(fixture.prev, survivor);
    discard speedlimitPeekAvailableUnits(fixture.speedlimit, failed);
    settings->worker_buckets[0].tokens_units = 0;
    tunnelPrevDownStreamPause(fixture.next, survivor);
    tunnelNextUpStreamPayload(fixture.prev, survivor, makePayload(&fixture, kTestSmallPayloadSize));
    tunnelPrevDownStreamPayload(fixture.next, failed, makePayload(&fixture, kTestSmallPayloadSize));

    const uint32_t recycled = twfRecycleCount();
    timerInjectionReset(1);
    tunnelNextUpStreamPayload(fixture.prev, failed, makePayload(&fixture, kTestPayloadLength));
    twfRequireEqualText(fixture.trace.seq, "IIuUFf", "failure sent an unexpected payload or terminal callback");
    twfRequire(! lineIsAlive(failed) && lineIsAlive(survivor), "failure closed the wrong set of lines");
    twfRequireEqualU32(twfRecycleCount() - recycled, 2, "failure did not release both of its queued buffers");

    fixture.next->fnFinU = twfNextFinish;
    tunnelNextUpStreamFinish(fixture.prev, survivor);
    lineDestroy(survivor);
    twfRequireEqualText(fixture.trace.seq, "IIuUFfPF", "the surviving line lost its paused output or Finish order");
    twfRequireEqualU32(fixture.trace.next_payload_bytes, kTestSmallPayloadSize, "the surviving line lost queued bytes");
    twfRequireOwnedLineReclaimed(failed, "failed SpeedLimit line");
    twfLinePoolTeardown(&pool);
    fixtureTeardown(&fixture);
    twfWorkerEnvTeardown(&fixture.env);
}

static void runPacketDrain(traffic_shaper_t *shaper)
{
    wtimer_t *timer = shaper->timer;
    twfRequire(timer != NULL, "packet FIFO had no drain timer");
    trafficshaperTimerCallback(timer);
    if (g_last_timer == timer)
        g_last_timer = NULL;
    weventSetUserData(timer, NULL);
    wtimerDelete(timer);
}

static void casePacketPacingAndFailure(bool upstream)
{
    twfSetCase("SpeedLimit shared packet line preserves packet boundaries and survives refused timers");
    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);
    tunnel_t      *t     = fixture.speedlimit;
    line_t        *line  = twfLineCreate(t->lstate_size);
    tunnel_chain_t chain = {.workers_count = 1, .packet_lines = &line, .contains_packet_node = true};
    t->chain             = &chain;
    timerInjectionReset(0);
    speedlimitTunnelUpStreamInit(t, line);
    speedlimit_lstate_t *state    = lineGetState(line, t);
    traffic_shaper_t    *shaper   = upstream ? &state->up : &state->down;
    traffic_shaper_t    *opposite = upstream ? &state->down : &state->up;
    const uint32_t      *sent     = upstream ? &fixture.trace.next_payload_bytes : &fixture.trace.prev_payload_bytes;
    LineTaskFnWithBuf    send     = upstream ? speedlimitTunnelUpStreamPayload : speedlimitTunnelDownStreamPayload;
    LineTaskFnWithBuf    reply    = upstream ? speedlimitTunnelDownStreamPayload : speedlimitTunnelUpStreamPayload;

    drop_warnings = 0;
    send(t, line, makePayload(&fixture, kTestBytesPerSecond + 1));
    twfRequire(drop_warnings == 1 && strstr(drop_message, "size exceeds one-second bucket capacity") != NULL &&
                   strstr(drop_message, upstream ? "sample_direction=upstream" : "sample_direction=downstream") !=
                       NULL &&
                   strstr(drop_message, "sample_payload_bytes=17, max_credit_bytes=16,") != NULL &&
                   strstr(drop_message, "node_dropped_payloads_total=1)") != NULL,
               "oversized packet warning omitted the capacity limit, actual bytes, direction or drop count");
    send(t, line, makePayload(&fixture, kTestBytesPerSecond + 1));
    speedlimit_tstate_t *settings = tunnelGetState(t);
    twfRequire(drop_warnings == 1 && atomicLoadU64Relaxed(&settings->dropped_payloads) == 2,
               "repeated oversized packet was not counted and rate-limited");
    twfRequire(*sent == 0 && trafficshaperPending(shaper) == 0, "unpayable packet blocked or escaped the FIFO");

    drainLineTokens(&fixture, line);
    send(t, line, makePayload(&fixture, 8));
    grantLineTokens(&fixture, line, 4);
    runPacketDrain(shaper);
    twfRequire(*sent == 0 && trafficshaperPending(shaper) == 1, "partial packet escaped the limiter");
    grantLineTokens(&fixture, line, 8);
    runPacketDrain(shaper);
    twfRequire(*sent == 8 && trafficshaperPending(shaper) == 0, "whole packet did not leave the FIFO");
    runPacketDrain(shaper);
    twfRequire(! shaper->locally_paused, "successful packet delivery held its producer");

    drainLineTokens(&fixture, line);
    /* Force ordinary queue admission refusal while one packet waits. */
    bufferbudgetInit(shaper->budget, (buffer_budget_cost_t) {8, kSpeedLimitMaxQueueCharge});
    send(t, line, makePayload(&fixture, 8));
    send(t, line, makePayload(&fixture, 1));
    twfRequire(trafficshaperPending(shaper) == 1 && shaper->locally_paused, "refusal discarded admitted packets");
    reply(t, line, makePayload(&fixture, 3));
    timerInjectionReset(1);
    runPacketDrain(shaper);
    twfRequire(trafficshaperPending(shaper) == 0 && ! shaper->locally_paused && trafficshaperPending(opposite) == 1 &&
                   lineIsAlive(line) && fixture.trace.prev_finish == 0 && fixture.trace.next_finish == 0,
               "timer refusal damaged the shared packet line, sibling direction or producer hold");
    grantLineTokens(&fixture, line, 4);
    send(t, line, makePayload(&fixture, 4));
    twfRequire(*sent == 12, "the packet direction did not recover after timer refusal");

    speedlimitTunnelWorkerStop(t, 0, wwLifecycleStartupRollback());
    twfRequireLineStateZeroed(line, t, "worker stop retained packet pacing state");
    twfLineDestroy(line);
    fixtureTeardown(&fixture);
}

int main(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "could not create SpeedLimit diagnostic logger");
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, captureDropWarning);
    caseFirstUpstreamScheduleFails();
    caseFirstDownstreamScheduleFails();
    caseRescheduleAfterPartialSliceFails();
    caseFinalResumeTickFails();
    caseResumeScheduleFails(true);
    caseResumeScheduleFails(false);
    caseFailureWithSharedCredit();
    casePacketPacingAndFailure(true);
    casePacketPacingAndFailure(false);

    networkloggerDestroy();
    printf("speedlimit_line_failure_test: all cases passed\n");
    return 0;
}
