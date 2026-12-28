/*
 * Covers: speedlimit line failure.
 * Cases: caseFirstUpstreamScheduleFails, caseFirstDownstreamScheduleFails,
 * caseRescheduleAfterPartialSliceFails, caseFinalWriteNeedsNoTimer, caseResumeScheduleFails,
 * caseFailureWithSharedCredit
 * CTest: waterwall.speedlimit_line_failure_unit
 */
/*
 * SpeedLimit drain-timer failure injection.
 *
 * A drain timer that cannot be created means the queued bytes of that one line can never leave. That is a
 * per-line resource failure. SpeedLimit must recycle everything it owned, abort that line and run each
 * cleanup exactly once without an orderly Finish. Every other line must stay usable.
 *
 * Initial and partial schedules, final handoff and retry rearm are covered.
 *   1. the first upstream schedule, with every byte still in the queue;
 *   2. the first downstream schedule, same ownership state;
 *   3. a reschedule after a partial slice, with a detached send buffer in flight;
 *   4. a final stream handoff when a new timer would be refused.
 */
#include "SpeedLimit/interface.h"
#include "SpeedLimit/structure.h"
#include "fixtures/managed_lines.h"
#include "tunnel_flow_advanced.h"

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
    if (cb != trafficshaperTimerCallback)
        return __real_wtimerAdd(loop, cb, timeout_ms, repeat);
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
    node_t           descriptor;
    tunnel_chain_t  *chain;
    tunnel_t        *prev;
    tunnel_t        *speedlimit;
    tunnel_t        *next;
    line_t          *failed_line;
    line_t          *survivor;
    unsigned         borrower_cleanups, owner_cleanups;
} speedlimit_fixture_t;

static void fixtureSetup(speedlimit_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);
    fixture->descriptor = nodeSpeedLimitGet();
    fixture->descriptor.node_settings_json =
        cJSON_Parse("{\"bytes-per-sec\":16,\"limit-mode\":\"per-line\",\"work-mode\":\"pause\"}");
    fixture->prev       = twfCreatePrevTunnel(&fixture->trace);
    fixture->speedlimit = fixture->descriptor.createHandle(&fixture->descriptor);
    fixture->next       = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->speedlimit != NULL, "failed to create the SpeedLimit tunnel");
    tunnelBind(fixture->prev, fixture->speedlimit);
    tunnelBind(fixture->speedlimit, fixture->next);
    tunnel_t *path[] = {fixture->prev, fixture->speedlimit, fixture->next};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), true);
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
    ls->line_bucket.last_refill_ms = wloopNowMonotonicMS(fixture->env.loop);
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

    line_t *sibling = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(sibling), IP_PROTO_TCP);

    const uint32_t before_next_payload = fixture->trace.next_payload;
    const uint32_t before_next_init    = fixture->trace.next_init;
    const uint32_t before_prev_finish  = fixture->trace.prev_finish;

    tunnelNextUpstreamInit(fixture->prev, sibling);
    twfRequireEqualU32(
        fixture->trace.next_init - before_next_init, 1, "the sibling line did not reach the next tunnel");

    // Small enough to pass on the very first grant, so it never needs a drain timer.
    tunnelUpstreamPayload(fixture->speedlimit, sibling, makePayload(fixture, 4));
    twfRequireEqualU32(fixture->trace.next_payload - before_next_payload,
                       1,
                       "the sibling line could not forward traffic after the failed line closed");
    twfRequireEqualU32(fixture->trace.prev_finish - before_prev_finish,
                       0,
                       "the sibling line was closed even though its timers were fine");

    tunnelCloseFrom(fixture->prev, sibling);
    twfRequireLineStateZeroed(sibling, fixture->speedlimit, "the sibling line state was not zeroed");
    twfReleaseObservedLine(sibling);
}

static void fixtureTeardown(speedlimit_fixture_t *fixture)
{
    releaseOrphanedTimer();
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->speedlimit);
    tunnelDestroy(fixture->next);
    memoryFree(fixture->descriptor.type);
    cJSON_Delete(fixture->descriptor.node_settings_json);
    twfWorkerEnvTeardown(&fixture->env);
}

// ---------------------------------------------------------------------------
// cases
// ---------------------------------------------------------------------------

static void caseFirstUpstreamScheduleFails(void)
{
    twfSetCase("first upstream schedule fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, l);
    drainLineTokens(&fixture, l);

    // The very first schedule of this line is the one that fails.
    timerInjectionReset(1);
    tunnelUpstreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestPayloadLength));

    twfRequireEqualText(fixture.trace.seq, "I", "an orderly Finish escaped after required bytes were lost");
    twfRequire(l->aborting, "missing Abort on drain refusal");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a payload escaped after the close decision");
    twfRequireEqualU32(twfRecycleCount() - recycled_start, 1, "the queued payload was not recycled exactly once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequire(! lineIsAlive(l) && twfLineRefCount(l) == 1, "failed line retained a participant or reference");

    requireSiblingLineStillWorks(&fixture);

    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void caseFirstDownstreamScheduleFails(void)
{
    twfSetCase("first downstream schedule fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, l);
    drainLineTokens(&fixture, l);

    timerInjectionReset(1);
    tunnelDownstreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestPayloadLength));

    twfRequireEqualText(fixture.trace.seq, "I", "an orderly Finish escaped after required bytes were lost");
    twfRequire(l->aborting, "missing Abort on drain refusal");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "a payload escaped after the close decision");
    twfRequireEqualU32(twfRecycleCount() - recycled_start, 1, "the queued payload was not recycled exactly once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequire(! lineIsAlive(l) && twfLineRefCount(l) == 1, "failed line retained a participant or reference");

    requireSiblingLineStillWorks(&fixture);

    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void caseRescheduleAfterPartialSliceFails(void)
{
    twfSetCase("reschedule after a partial slice fails");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, l);
    drainLineTokens(&fixture, l);

    // The first schedule succeeds, so the payload is queued and the previous side is paused.
    timerInjectionReset(0);
    tunnelUpstreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestPayloadLength));
    twfRequireEqualText(fixture.trace.seq, "I", "queued payload reached the next side");
    twfRequire(tunnelConsumerPaused(fixture.prev, l, true), "queued payload failed to pause its source");

    speedlimit_lstate_t *ls = lineGetState(l, fixture.speedlimit);
    twfRequire(ls->up.timer != NULL, "the first upstream drain timer was not armed");

    wtimer_t *armed_timer = ls->up.timer;

    // Enough tokens for a slice but not for the whole queued buffer, so the drain detaches a send buffer and then
    // has to arm a follow-up timer, which is the call that fails.
    grantLineTokens(&fixture, l, kTestPayloadLength / 4U);
    timerInjectionReset(1);
    trafficshaperTimerCallback(armed_timer);

    twfRequireEqualText(fixture.trace.seq, "I", "an orderly Finish escaped after required bytes were lost");
    twfRequire(l->aborting, "missing Abort on drain refusal");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "the detached slice was forwarded after the close decision");
    // one detached slice plus the remainder still sitting in the queue
    twfRequireEqualU32(twfRecycleCount() - recycled_start,
                       2,
                       "the detached slice and the queued remainder were not each recycled once");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "the failing line state was not zeroed");
    twfRequire(! lineIsAlive(l) && twfLineRefCount(l) == 1, "failed line retained a participant or reference");

    // The callback detached the timer from the line state before the failure, so the test owns it now.
    g_last_timer = armed_timer;
    releaseOrphanedTimer();

    requireSiblingLineStillWorks(&fixture);

    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void caseFinalWriteNeedsNoTimer(void)
{
    twfSetCase("a final stream write and release need no follow-up timer");

    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t *l = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    const uint32_t recycled_start = twfRecycleCount();

    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, l);
    drainLineTokens(&fixture, l);

    timerInjectionReset(0);
    tunnelUpstreamPayload(fixture.speedlimit, l, makePayload(&fixture, kTestSmallPayloadSize));
    twfRequireEqualText(fixture.trace.seq, "I", "queued payload reached the next side");
    twfRequire(tunnelConsumerPaused(fixture.prev, l, true), "queued payload failed to pause its source");

    speedlimit_lstate_t *ls          = lineGetState(l, fixture.speedlimit);
    wtimer_t            *armed_timer = ls->up.timer;
    twfRequire(armed_timer != NULL, "the first upstream drain timer was not armed");

    // A final slice with no rate work left must not depend on a timer.
    grantLineTokens(&fixture, l, kTestSmallPayloadSize);
    timerInjectionReset(1);
    trafficshaperTimerCallback(armed_timer);

    twfRequire(g_timer_calls == 0 && ! ls->up.timer && lineCanStartWork(l, fixture.speedlimit),
               "final stream write attempted an unnecessary timer");
    twfRequireEqualText(fixture.trace.seq, "IP", "missing completed write");
    twfRequire(! tunnelConsumerPaused(fixture.prev, l, true), "a completed write did not release its source");
    twfRequireEqualU32(twfRecycleCount() - recycled_start, 1, "the transferred front buffer was not recycled once");
    tunnelCloseFrom(fixture.prev, l);
    twfRequireLineStateZeroed(l, fixture.speedlimit, "completed line state was not zeroed");
    twfRequire(! lineIsAlive(l) && twfLineRefCount(l) == 1, "completed line retained a participant or reference");

    g_last_timer = armed_timer;
    releaseOrphanedTimer();

    requireSiblingLineStillWorks(&fixture);

    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void caseResumeScheduleFails(bool upstream)
{
    twfSetCase("consumer release cannot arm queued drain");
    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t *l = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, l);
    drainLineTokens(&fixture, l);
    if (upstream)
        tunnelUpstreamPayload(fixture.speedlimit, l, makePayload(&fixture, 8));
    else
        tunnelDownstreamPayload(fixture.speedlimit, l, makePayload(&fixture, 8));
    speedlimit_lstate_t *ls      = lineGetState(l, fixture.speedlimit);
    wtimer_t            *pending = upstream ? ls->up.timer : ls->down.timer;
    tunnelHoldPressure(upstream ? fixture.next : fixture.prev, l, upstream);
    trafficshaperTimerCallback(pending);
    releaseOrphanedTimer();
    twfRequire(fixture.trace.next_payload == 0 && fixture.trace.prev_payload == 0,
               "paused drain sent payload before retry failure");
    timerInjectionReset(1);
    tunnelReleaseInput(upstream ? fixture.next : fixture.prev, l, upstream);
    twfRequireEqualText(
        fixture.trace.seq, "I", "retry timer failure did not close both directions without releasing source");
    twfRequireLineStateZeroed(l, fixture.speedlimit, "retry timer failure retained queued state");
    requireSiblingLineStillWorks(&fixture);
    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

static void checkFailedLineCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    speedlimit_fixture_t *fixture = container_of(twfTrace(t), speedlimit_fixture_t, trace);
    if (line != fixture->failed_line)
        return;
    twfRequire(lineIsAlive(line) && reason == kLineCleanupAbort, "missing forced cleanup");
    twfRequireLineStateZeroed(line, fixture->speedlimit, "failure retained limiter state during cleanup");
    if (t == fixture->next)
        twfRequire(! fixture->owner_cleanups && ++fixture->borrower_cleanups == 1, "wrong borrower cleanup order");
    else
        twfRequire(fixture->borrower_cleanups == 1 && ++fixture->owner_cleanups == 1, "wrong owner cleanup order");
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
    line_t *failed = fixture.failed_line = twfObservedLine(fixture.prev);
    line_t *survivor = fixture.survivor = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(failed), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(survivor), IP_PROTO_TCP);
    fixture.next->onLineCleanup = fixture.prev->onLineCleanup = checkFailedLineCleanup;
    fixture.next->fnPayloadU = checkSurvivingOutput;

    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, failed);
    tunnelNextUpstreamInit(fixture.prev, survivor);
    discard speedlimitPeekAvailableUnits(fixture.speedlimit, failed);
    settings->worker_buckets[0].tokens_units = 0;
    tunnelHoldPressure(fixture.next, survivor, true);
    tunnelNextUpstreamPayload(fixture.prev, survivor, makePayload(&fixture, kTestSmallPayloadSize));
    tunnelPrevDownstreamPayload(fixture.next, failed, makePayload(&fixture, kTestSmallPayloadSize));

    const uint32_t recycled = twfRecycleCount();
    timerInjectionReset(1);
    tunnelNextUpstreamPayload(fixture.prev, failed, makePayload(&fixture, kTestPayloadLength));
    twfRequire(fixture.owner_cleanups == 1 && fixture.borrower_cleanups == 1, "missing forced cleanup");
    twfRequireEqualText(fixture.trace.seq, "II", "failure sent an unexpected payload or terminal callback");
    twfRequire(! lineIsAlive(failed) && lineIsAlive(survivor), "failure closed the wrong set of lines");
    twfRequireEqualU32(twfRecycleCount() - recycled, 2, "failure did not release both of its queued buffers");

    tunnelCloseFrom(fixture.prev, survivor);
    twfRequireEqualText(fixture.trace.seq, "IIPF", "the surviving line lost its paused output or Finish order");
    twfRequireEqualU32(fixture.trace.next_payload_bytes, kTestSmallPayloadSize, "the surviving line lost queued bytes");
    twfReleaseObservedLine(failed);
    twfReleaseObservedLine(survivor);
    fixtureTeardown(&fixture);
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

static void checkPacketRoute(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    routing_context_t *route = lineGetRoutingContext(line);
    twfRequire(route->src_ctx.domain != NULL && ! route->src_ctx.domain_constant &&
                   strcmp(route->src_ctx.domain, "first") == 0 && route->dest_ctx.domain != NULL &&
                   strcmp(route->dest_ctx.domain, "seen") == 0 && route->local_listener_port == 101 &&
                   route->peer_source_port == 202,
               "paced packet lost delivery-time routing metadata");
    addresscontextDomainSetByString(&route->dest_ctx, "replaced");
    if (t->prev != NULL)
        twfNextPayload(t, line, buf);
    else
        twfPrevPayload(t, line, buf);
}

static void casePacketPacingAndFailure(bool upstream)
{
    twfSetCase("SpeedLimit shared packet line preserves packet boundaries and survives refused timers");
    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);
    tunnel_t      *t     = fixture.speedlimit;
    line_t        *line  = tunnelchainGetWorkerPacketLine(fixture.chain, 0);
    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, line);
    speedlimit_lstate_t *state    = lineGetState(line, t);
    traffic_shaper_t    *shaper   = upstream ? &state->up : &state->down;
    traffic_shaper_t    *opposite = upstream ? &state->down : &state->up;
    const uint32_t      *sent     = upstream ? &fixture.trace.next_payload_bytes : &fixture.trace.prev_payload_bytes;
    LineTaskFnWithBuf    send     = upstream ? tunnelUpstreamPayload : tunnelDownstreamPayload;
    LineTaskFnWithBuf    reply    = upstream ? tunnelDownstreamPayload : tunnelUpstreamPayload;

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
    char               borrowed[] = "first";
    routing_context_t *route      = lineGetRoutingContext(line);
    addresscontextDomainSetConstMem(&route->src_ctx, borrowed, 5);
    addresscontextDomainSetByString(&route->dest_ctx, "seen");
    route->local_listener_port = 101;
    route->peer_source_port    = 202;
    fixture.next->fnPayloadU = fixture.prev->fnPayloadD = checkPacketRoute;
    sbuf_t      *paced                                  = makePayload(&fixture, 8);
    const size_t cost = sbufGetQueueCharge(paced) + routingcontextSnapshotCharge(route);
    send(t, line, paced);
    twfRequire(bufferbudgetGetUsage(shaper->budget).charge >= cost, "retained packet route was not charged");
    borrowed[0] = 'X';
    addresscontextReset(&route->src_ctx);
    addresscontextDomainSetByString(&route->dest_ctx, "later");
    route->local_listener_port = 303;
    route->peer_source_port    = 404;
    grantLineTokens(&fixture, line, 4);
    runPacketDrain(shaper);
    twfRequire(*sent == 0 && trafficshaperPending(shaper) == 1, "partial packet escaped the limiter");
    grantLineTokens(&fixture, line, 8);
    runPacketDrain(shaper);
    twfRequire(*sent == 8 && trafficshaperPending(shaper) == 0, "whole packet did not leave the FIFO");
    twfRequire(route->src_ctx.domain == NULL && route->dest_ctx.domain != NULL &&
                   strcmp(route->dest_ctx.domain, "later") == 0 && route->local_listener_port == 303 &&
                   route->peer_source_port == 404 && bufferbudgetGetUsage(shaper->budget).charge == 0,
               "paced packet changed the live route or retained its charge");
    fixture.next->fnPayloadU = twfNextPayload;
    fixture.prev->fnPayloadD = twfPrevPayload;
    runPacketDrain(shaper);
    twfRequire(! shaper->packet_hold, "successful packet delivery held its producer");

    drainLineTokens(&fixture, line);
    /* Force ordinary queue admission refusal while one packet waits. */
    bufferbudgetInit(shaper->budget, (buffer_budget_cost_t) {8, kSpeedLimitMaxQueueCharge});
    send(t, line, makePayload(&fixture, 8));
    send(t, line, makePayload(&fixture, 1));
    twfRequire(trafficshaperPending(shaper) == 1 && shaper->packet_hold, "refusal discarded admitted packets");
    reply(t, line, makePayload(&fixture, 3));
    timerInjectionReset(1);
    runPacketDrain(shaper);
    twfRequire(trafficshaperPending(shaper) == 0 && ! shaper->packet_hold && trafficshaperPending(opposite) == 1 &&
                   lineIsAlive(line) && fixture.trace.prev_finish == 0 && fixture.trace.next_finish == 0,
               "timer refusal damaged the shared packet line, sibling direction or producer hold");
    grantLineTokens(&fixture, line, 4);
    send(t, line, makePayload(&fixture, 4));
    twfRequire(*sent == 12, "the packet direction did not recover after timer refusal");

    // The packet role still needs an independent release turn, even
    // with an exact grant. Refuse it after the whole packet is detached.
    drainLineTokens(&fixture, line);
    timerInjectionReset(0);
    send(t, line, makePayload(&fixture, 4));
    grantLineTokens(&fixture, line, 4);
    timerInjectionReset(1);
    runPacketDrain(shaper);
    twfRequire(*sent == 12 && g_timer_calls == 1 && trafficshaperPending(shaper) == 0 && ! shaper->packet_hold &&
                   trafficshaperPending(opposite) == 1 && lineIsAlive(line),
               "a refused final packet timer leaked its candidate or damaged the other direction");

    speedlimitTunnelWorkerQuiesce(t, 0, wwLifecycleStartupRollback());
    speedlimitTunnelWorkerStop(t, 0, wwLifecycleStartupRollback());
    twfRequireLineStateZeroed(line, t, "worker stop retained packet pacing state");
    twfRequire(lineIsAlive(line) && twfLineRefCount(line) == 1, "worker stop retired a packet line");
    fixtureTeardown(&fixture);
}

static void casePacketFinish(bool upstream)
{
    twfSetCase("SpeedLimit packet Finish drops queues, forwards once and preserves the worker line");
    speedlimit_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t *packet = tunnelchainGetWorkerPacketLine(fixture.chain, 0);
    timerInjectionReset(0);
    tunnelNextUpstreamInit(fixture.prev, packet);
    tunnelPrevDownstreamEst(fixture.next, packet);
    tunnelNextUpstreamEst(fixture.prev, packet);
    drainLineTokens(&fixture, packet);
    tunnelNextUpstreamPayload(fixture.prev, packet, makePayload(&fixture, 4));
    tunnelPrevDownstreamPayload(fixture.next, packet, makePayload(&fixture, 4));
    if (upstream)
        tunnelNextUpstreamFinish(fixture.prev, packet);
    else
        tunnelPrevDownstreamFinish(fixture.next, packet);
    twfRequireEqualText(fixture.trace.seq, upstream ? "IeEuUF" : "IeEuUf", "packet callbacks reflected or reordered");
    twfRequireLineStateZeroed(packet, fixture.speedlimit, "packet Finish retained pacing state");
    twfRequire(lineIsAlive(packet) && twfLineRefCount(packet) == 1, "Finish retired the shared packet line");
    timerInjectionReset(0);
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
    caseFinalWriteNeedsNoTimer();
    caseResumeScheduleFails(true);
    caseResumeScheduleFails(false);
    caseFailureWithSharedCredit();
    casePacketFinish(true);
    casePacketFinish(false);
    casePacketPacingAndFailure(true);
    casePacketPacingAndFailure(false);

    networkloggerDestroy();
    printf("speedlimit_line_failure_test: all cases passed\n");
    return 0;
}
