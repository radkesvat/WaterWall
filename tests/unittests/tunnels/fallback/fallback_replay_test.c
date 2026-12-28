/*
 * Covers delayed fallback under WW input accounting, writer admission, coalescing
 * and splice storage. The fixture owns the normal line and the replay slot borrows it.
 * A deterministic scheduled-task fixture supplies the timer without external I/O.
 * CTest: waterwall.fallback_replay_unit
 */
#include "FallbackReplay/fallback_replay.h"

#include "fixtures/protocols/fallback_finish_lifetime_fixture.h"
#include "fixtures/protocols/proxy_deadline.h"
#include "fixtures/protocols/splice_source.h"
#include "tunnel_dispatch.h"
#include "wfrand.h"

typedef struct replay_fixture_s
{
    twf_worker_env_t          env;
    tunnel_chain_t           *chain;
    fallback_finish_fixture_t branch;
    fallback_replay_config_t  config;
    tunnel_t                 *source;
    tunnel_t                 *node;
    line_t                   *line;
    buffer_budget_t           budget;
    fallback_replay_result_e  task_result;
    unsigned                  task_calls;
    bool                      collecting;
    bool                      inject_payload;
    bool                      require_ordinary;
    sbuf_t                   *expected_buffer;
} replay_fixture_t;

static fallback_replay_t *replayState(replay_fixture_t *fixture)
{
    return lineGetState(fixture->line, fixture->node);
}

static sbuf_t *ordinary(replay_fixture_t *fixture, const char *text)
{
    const uint32_t length = (uint32_t) stringLength(text);
    sbuf_t        *buffer =
        bufferpoolGetBestFit(fixture->env.pool, length, bufferpoolGetLargeBufferPadding(fixture->env.pool));
    sbufWrite(buffer, text, length);
    sbufSetLength(buffer, length);
    return buffer;
}

static sbuf_t *largeOrdinary(replay_fixture_t *fixture, const char *text)
{
    const uint32_t length = (uint32_t) stringLength(text);
    sbuf_t        *buffer = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufWrite(buffer, text, length);
    sbufSetLength(buffer, length);
    return buffer;
}

static input_result_t capturePayload(tunnel_t *branch, line_t *line, input_t *incoming)
{
    sbuf_t                    *buffer  = inputTake(incoming);
    fallback_finish_fixture_t *capture = fallbackFinishFixture(branch);
    replay_fixture_t          *fixture = *(replay_fixture_t **) tunnelGetState(capture->node);
    const uint32_t             length  = sbufGetLength(buffer);

    twfRequire(length < sizeof(capture->received) - capture->received_len, "replay capture overflowed");
    if (fixture->require_ordinary)
        twfRequire(! sbufIsSplice(buffer), "exhausted splice inventory did not select ordinary merge");
    if (fixture->expected_buffer != NULL)
        twfRequire(buffer == fixture->expected_buffer, "sole suitable buffer was unnecessarily replaced");
    sbufReadRangeToMemory(buffer, capture->received + capture->received_len, length);
    capture->received_len += length;
    ++capture->payload_calls;
    lineReuseBuffer(line, buffer);

    if (fixture->inject_payload)
    {
        fixture->inject_payload = false;
        const unsigned calls    = capture->payload_calls;
        tunnelNextUpstreamPayload(fixture->source, line, ordinary(fixture, "-nested"));
        twfRequireEqualU32(capture->payload_calls, calls, "replay recursively entered a busy branch");
    }
    return kInputReady;
}

static void replayTask(tunnel_t *owner, line_t *line)
{
    replay_fixture_t *fixture = *(replay_fixture_t **) tunnelGetState(owner);
    ++fixture->task_calls;
    fixture->task_result = fallbackReplayOnTask(replayState(fixture), owner, line);
    if (fixture->task_result == kFallbackReplayRefused)
        tunnelFailLine(owner, line);
}

static void ignoreControl(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

/* Model a parser that keeps the wire transcript available until its route
 * decision. New input during selected Init must queue outside this view. */
static input_result_t replayInput(tunnel_t *owner, line_t *line, input_t *input)
{
    replay_fixture_t  *fixture = *(replay_fixture_t **) tunnelGetState(owner);
    fallback_replay_t *replay  = replayState(fixture);
    if (fixture->collecting)
        return kInputReady;
    twfRequire(inputStream(input) != NULL, "fallback was not a stream");
    fallback_replay_result_e result;
    if (replay->branch == NULL)
    {
        fallbackReplayBegin(replay, line, fixture->branch.fallback, &fixture->config);
        tunnelSelectUpstreamInit(owner, line, fixture->branch.fallback);
        if (! tunnelCanSend(owner, line, true))
            return kInputReady;
        fallbackReplayMarkInitialized(replay);
        result = fallbackReplayInitDone(replay, owner, line, replayTask);
    }
    else
        result = fallbackReplaySubmit(replay, owner, line, replayTask);
    if (result == kFallbackReplayRefused)
        tunnelFailLine(owner, line);
    return kInputReady;
}

static void replayFinish(tunnel_t *owner, line_t *line)
{
    fallbackReplayCloseFromPrev(lineGetState(line, owner), owner, line);
}

static void releaseReplay(tunnel_t *owner, line_t *line, line_cleanup_reason_t reason)
{
    discard reason;
    fallbackReplayDestroy(lineGetState(line, owner));
    lineZeroState(lineGetState(line, owner), sizeof(fallback_replay_t));
}

static void setup(replay_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, 64 * 1024, 64);
    fallbackFinishResetScheduledTask();
    fixture->config.delay_ms = 7;
    fixture->source          = tunnelCreate(NULL, 0, 0);
    fixture->node            = tunnelCreate(NULL, sizeof(replay_fixture_t *), sizeof(fallback_replay_t));
    twfRequire(fixture->source && fixture->node, "failed to construct replay fixture");
    *(replay_fixture_t **) tunnelGetState(fixture->node) = fixture;
    fixture->branch.node                                 = fixture->node;
    fixture->node->fnInitU                               = ignoreControl;
    fixture->node->fnEstD                                = ignoreControl;
    fixture->node->fnPayloadU                            = replayInput;
    fixture->node->fnFinishU                             = replayFinish;
    fixture->node->onLineCleanup                         = releaseReplay;
    fixture->node->onRetryUpstream                       = replayTask;
    fallbackFinishCreateBranch(&fixture->branch);
    fixture->branch.fallback->fnPayloadU = capturePayload;
    static node_t endpoint               = {.type = (char *) "FallbackFixture", .flags = kNodeFlagSupportsSplice};
    fixture->source->node = fixture->node->node = fixture->branch.fallback->node = &endpoint;
    tunnelBind(fixture->source, fixture->node);
    tunnelBindDown(fixture->node, fixture->branch.fallback);
    fixture->chain =
        twfChainCreate((tunnel_t *[]) {fixture->source, fixture->node, fixture->branch.fallback}, 3, false);
    fixture->line = twfObservedLine(fixture->source);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->source, fixture->line);
}

static void teardown(replay_fixture_t *fixture)
{
    twfRequire(! g_fallback_finish_task.pending, "fixture retained a scheduled task");
    if (lineIsAlive(fixture->line))
        tunnelCloseFrom(fixture->source, fixture->line);
    twfRequire(! lineInputCost(fixture->line, true).charge, "WW retained a cleanup charge");
    bufferbudgetAssertEmpty(&fixture->budget);
    twfReleaseObservedLine(fixture->line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->branch.fallback);
    tunnelDestroy(fixture->node);
    tunnelDestroy(fixture->source);
    twfWorkerEnvTeardown(&fixture->env);
}

static void queueDuringInit(fallback_finish_fixture_t *branch, line_t *line)
{
    replay_fixture_t *fixture = *(replay_fixture_t **) tunnelGetState(branch->node);
    /* Only B reaches the replay buffer on this turn. C remains in the dispatcher. */
    for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(branch->fallback, line);
    tunnelUpstreamPayload(branch->node, line, largeOrdinary(fixture, "B"));
    tunnelUpstreamPayload(branch->node, line, largeOrdinary(fixture, "C"));
    twfRequire(lineCanStartWork(line, branch->node) && ! branch->payload_calls && ! g_fallback_finish_task.pending,
               "queued input interrupted startup");
}

static void caseQueuedStartup(void)
{
    for (unsigned stop = 0; stop < 2; ++stop)
    {
        twfSetCase("startup distinguishes delivered from queued input across a worker yield");
        replay_fixture_t fixture;
        setup(&fixture);
        fixture.branch.inject_during_init = queueDuringInit;
        tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "A"));
        twfRequire(wloopDeferPending(&fixture.env.worker.dispatch.wake) && lineRunnableEventCount(fixture.line) == 1 &&
                       lineInputCost(fixture.line, true).bytes == 3 && lineQueuedCost(fixture.line, true).bytes == 1 &&
                       tunnelInputBytes(fixture.node, fixture.line, true) == 2 && g_fallback_finish_task.pending,
                   "queued C entered the view early or B missed its first turn");
        if (stop)
        {
            tunnelDispatchQuiesce(&fixture.env.worker);
            tunnelDispatchDrain(&fixture.env.worker);
        }
        else
            discard wloopProcessEvents(fixture.env.loop, 0);
        twfRequire(! lineRunnableEventCount(fixture.line) && ! fixture.branch.payload_calls,
                   "startup input leaked or bypassed the delay");
        fallbackFinishDriveDelayedTask();
        if (! stop)
        {
            twfRequire(fixture.branch.payload_calls == 1 && fixture.task_calls == 1,
                       "startup split the delayed batch or repeated the task");
            twfRequireEqualText((const char *) fixture.branch.received, "ABC", "compaction changed startup order");
        }
        else
            twfRequire(! lineIsAlive(fixture.line) && ! fixture.branch.payload_calls && ! fixture.branch.finish_calls &&
                           ! fixture.task_calls,
                       "Stop leaked a prefix or reported a successful Finish");
        teardown(&fixture);
    }
}

static void caseRetainedBudget(bool overflow)
{
    twfSetCase("an in-flight delayed transcript follows its WW directional binding");
    replay_fixture_t fixture;
    setup(&fixture);
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "one"));
    const buffer_budget_cost_t retained = lineInputCost(fixture.line, true);
    twfRequire(retained.bytes == 3 && retained.charge && ! lineQueuedCost(fixture.line, true).charge,
               "a delayed transcript was not charged exactly once");
    bufferbudgetInit(&fixture.budget, (buffer_budget_cost_t) {.bytes = 3, .charge = retained.charge});
    twfRequire(! lineTryRebindBudget(fixture.node, fixture.line, true, &fixture.budget, retained.charge - 1) &&
                   ! fixture.budget.used.charge,
               "a refused transfer moved a delayed transcript");
    twfRequire(lineTryRebindBudget(fixture.node, fixture.line, true, &fixture.budget, retained.charge) &&
                   fixture.budget.used.charge == retained.charge && fixture.budget.used.bytes == 3,
               "a fitting delayed transcript did not follow its binding");
    if (overflow)
        tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "x"));
    else
        twfRequire(lineTryRebindBudget(fixture.node, fixture.line, true, NULL, SIZE_MAX) &&
                       ! fixture.budget.used.charge,
                   "restoring the default left the old charge behind");
    fallbackFinishDriveDelayedTask();
    if (overflow)
        twfRequire(fixture.line->aborting && ! fixture.task_calls && ! fixture.branch.payload_calls,
                   "overflow left a runnable timer or delivered an incomplete batch");
    else
        twfRequireEqualText((char *) fixture.branch.received, "one", "rebind lost a delayed batch");
    teardown(&fixture);
}

static void caseCompactSubmit(void)
{
    twfSetCase("many one-byte fallback arrivals stay in compact WW storage");
    replay_fixture_t fixture;
    setup(&fixture);
    for (unsigned i = 0; i < 128; ++i)
        tunnelNextUpstreamPayload(fixture.source, fixture.line, largeOrdinary(&fixture, "x"));
    twfRequire(tunnelInputBytes(fixture.node, fixture.line, true) == 128 &&
                   lineInputCost(fixture.line, true).charge < (128U << 10),
               "delayed replay pinned 128 full receive allocations");
    fallbackFinishDriveDelayedTask();
    twfRequire(fixture.branch.payload_calls == 1 && fixture.branch.received_len == 128,
               "compaction changed the delayed batch");
    for (unsigned i = 0; i < 128; ++i)
        twfRequire(fixture.branch.received[i] == 'x', "compaction changed replay bytes");
    teardown(&fixture);
}

static void caseInitialAndReentrantZeroDelay(void)
{
    twfSetCase("protected startup submits one transcript before nested uploads");
    replay_fixture_t fixture;
    setup(&fixture);
    fixture.config.delay_ms = 0;
    fixture.collecting      = true;
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "initial"));
    fixture.collecting     = false;
    fixture.inject_payload = true;
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "-tail"));
    twfRequire(fixture.branch.payload_calls == 2 && ! g_fallback_finish_task.pending,
               "nested input interrupted or merged with the original transcript");
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "-later"));
    twfRequireEqualText((char *) fixture.branch.received, "initial-tail-nested-later", "replay order changed");
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) == 0, "zero-delay replay left a deferred callback");
    teardown(&fixture);
}

static void caseExpiredTask(void)
{
    twfSetCase("a due fallback task cannot enter after the close deadline");
    twfSetTimeMS(twfRealTimeMS());
    replay_fixture_t fixture;
    setup(&fixture);
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "initial"));
    twfExpireProxyInput(fixture.branch.fallback, fixture.node, fixture.line, false);
    fallbackFinishDriveDelayedTask();
    twfRequire(! fixture.task_calls && ! fixture.branch.payload_calls && fixture.line->aborting &&
                   ! lineIsAlive(fixture.line),
               "expired replay entered the callback or retained the line");
    teardown(&fixture);
    twfSetTimeMS(0);
}

static void caseSchedulerRefusal(void)
{
    twfSetCase("required replay scheduling refusal aborts without output");
    replay_fixture_t fixture;
    setup(&fixture);
    g_fallback_finish_task.refuse = true;
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "retained"));
    twfRequire(fixture.line->aborting && ! lineIsAlive(fixture.line) && ! fixture.branch.payload_calls &&
                   ! fixture.branch.finish_calls && ! g_fallback_finish_task.pending,
               "refusal leaked replay or a task");
    teardown(&fixture);
}

static void caseJitteredBatch(bool sample_zero)
{
    twfSetCase("jitter samples one bounded delay for the complete pending batch");
    replay_fixture_t fixture;
    setup(&fixture);
    fixture.config.delay_ms  = sample_zero ? 1 : 7;
    fixture.config.jitter_ms = sample_zero ? 1 : 2;
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "random initialization failed");
    if (sample_zero)
    {
        /* This stream's first draw selects zero from the inclusive 0..2 ms range. */
        const uint8_t key[32] = {0};
        wfrandTestReset(key, 2);
    }
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "jitter"));
    const uint32_t delay = g_fallback_finish_task.delay_ms;
    twfRequire(g_fallback_finish_task.pending && (sample_zero ? delay == 0 : (delay >= 5 && delay <= 9)),
               "configured delay did not schedule its jittered line task");
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "-later"));
    twfRequireEqualU32(g_fallback_finish_task.delay_ms, delay, "additional input restarted the pending batch delay");
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.branch.payload_calls, 1, "jittered FIFO did not merge into one batch");
    twfRequireEqualText((const char *) fixture.branch.received, "jitter-later", "jittered batch changed FIFO bytes");
    teardown(&fixture);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
}

static void caseLateTask(bool dead_line)
{
    twfSetCase(dead_line ? "scheduled task canceled after owner line death" : "late task after replay retirement");
    replay_fixture_t fixture;
    setup(&fixture);
    tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "discard"));
    if (dead_line)
        tunnelFailLine(fixture.node, fixture.line);
    else
        fallbackReplayDestroy(replayState(&fixture));
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.task_calls, dead_line ? 0 : 1, "late-task dispatch did not respect logical life");
    if (! dead_line)
        twfRequire(fixture.task_result == kFallbackReplayGone, "retired replay did not report Gone to a late task");
    twfRequireEqualU32(fixture.branch.payload_calls, 0, "retired replay delivered discarded bytes");
    teardown(&fixture);
}

#if WW_HAVE_SPLICE
static sbuf_t *pipePayload(replay_fixture_t *fixture)
{
    static const char prefix[] = "pipe-";
    static const char body[]   = "body";
    const uint16_t    padding  = bufferpoolGetLargeBufferPadding(fixture->env.pool);
    sbuf_t           *buffer   = twfTrackAcquired(testSpliceSourceBuffer(padding + 32, sizeof(body) - 1));
    twfRequire(write(sbufSpliceMetadata(buffer).pipefd[1], body, sizeof(body) - 1) == sizeof(body) - 1,
               "failed to populate fixture's private pipe body");
    buffer->capacity = buffer->initial_headroom + sizeof(body) - 1;
    sbufSetLength(buffer, sizeof(body) - 1);
    sbufShiftLeft(buffer, sizeof(prefix) - 1);
    memoryCopy(sbufGetMutablePtr(buffer), prefix, sizeof(prefix) - 1);
    return buffer;
}

static void caseSpliceBatch(bool force_ordinary, bool sole)
{
    twfSetCase(sole             ? "sole suitable splice transcript preserves identity"
               : force_ordinary ? "mixed batch preserves bytes with exhausted destination inventory"
                                : "mixed ordinary and resident-prefix private-pipe transcript");
    replay_fixture_t fixture;
    setup(&fixture);
    fixture.config.delay_ms  = 0;
    fixture.require_ordinary = force_ordinary;
    if (! sole)
    {
        fixture.collecting = true;
        tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "before-"));
    }
    sbuf_t *pipe = pipePayload(&fixture);
    if (sole)
        fixture.expected_buffer = pipe;
    tunnelNextUpstreamPayload(fixture.source, fixture.line, pipe);
    test_splice_inventory_hold_t held = {0};
    if (force_ordinary)
        held = testSpliceInventoryHoldAvailable(fixture.env.pool);
    if (! sole)
    {
        fixture.collecting = false;
        tunnelNextUpstreamPayload(fixture.source, fixture.line, ordinary(&fixture, "-after"));
    }
    twfRequireEqualU32(fixture.branch.payload_calls, 1, "mixed transcript emitted more than one batch");
    twfRequireEqualText((const char *) fixture.branch.received,
                        sole ? "pipe-body" : "before-pipe-body-after",
                        "mixed transcript corrupted resident prefix or private body");
    testSpliceInventoryReleaseHeld(&held);
    teardown(&fixture);
}

static void caseSplicePressure(void)
{
    twfSetCase("a failed transfer keeps a retained splice batch intact");
    replay_fixture_t fixture;
    setup(&fixture);
    tunnelNextUpstreamPayload(fixture.source, fixture.line, pipePayload(&fixture));
    const buffer_budget_cost_t cost = lineInputCost(fixture.line, true);
    bufferbudgetInit(&fixture.budget, (buffer_budget_cost_t) {.bytes = cost.bytes, .charge = cost.charge - 1});
    twfRequire(! lineTryRebindBudget(fixture.node, fixture.line, true, &fixture.budget, SIZE_MAX),
               "an over-limit splice batch moved to a smaller binding");
    fallbackFinishDriveDelayedTask();
    twfRequireEqualText((const char *) fixture.branch.received, "pipe-body", "refusal consumed retained pipe bytes");
    teardown(&fixture);
}
#endif

int main(void)
{
    caseQueuedStartup();
    caseRetainedBudget(false);
    caseRetainedBudget(true);
    caseCompactSubmit();
    caseInitialAndReentrantZeroDelay();
    caseExpiredTask();
    caseSchedulerRefusal();
    caseJitteredBatch(false);
    caseJitteredBatch(true);
    caseLateTask(false);
    caseLateTask(true);
#if WW_HAVE_SPLICE
    caseSpliceBatch(false, true);
    caseSpliceBatch(false, false);
    caseSpliceBatch(true, false);
    caseSplicePressure();
#endif
    printf("fallback_replay_test: all cases passed\n");
    return 0;
}
