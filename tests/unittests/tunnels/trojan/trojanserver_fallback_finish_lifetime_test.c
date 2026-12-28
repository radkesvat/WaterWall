/*
 * Covers: trojanserver fallback finish lifetime; the explicit inputs, callbacks and expected results
 * below define this suite.
 * Cases: caseNoPendingPayload, casePendingFifoFlushAndDeadTask,
 * caseReentrantNonterminalCallbacksAreAbsorbed, caseReentrantBranchFinishIsAbsorbed,
 * caseOrdinaryDelayedBatchWaitsForResume, caseZeroDelayIsInlineAndRetainedBytesDoNotOvertake,
 * caseAlreadyPausedCloseFlushesLocalBatch, caseMixedSpliceFinalBatch; the driver lists the remaining
 * cases
 * CTest: waterwall.trojanserver_fallback_finish_lifetime_unit
 */
#include "TrojanServer/internal.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/protocols/fallback_finish_lifetime_fixture.h"

enum
{
    kTestLargeBufferSize = 64 * 1024
};

typedef struct trojanserver_fallback_fixture_s
{
    twf_worker_env_t          env;
    tunnel_chain_t           *chain;
    tunnel_t                 *normal;
    twf_trace_t               trace;
    fallback_finish_fixture_t fallback;
    tunnel_t                 *prev;
    tunnel_t                 *node;
    line_t                   *line;
} trojanserver_fallback_fixture_t;

static void requireTrojanStateZero(fallback_finish_fixture_t *fallback, line_t *line)
{
    twfRequireLineStateZeroed(line, fallback->node, "TrojanServer state survived fallback Finish");
}

static void injectTrojanNonterminal(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnel_t *branch = fallback->fallback;

    tunnelPrevDownstreamPayload(branch, line, fallbackFinishMakePayload(lineGetBufferPool(line), "reply"));
    tunnelPrevDownstreamEst(branch, line);
    tunnelHoldPressure(branch, line, true);
    tunnelReleaseInput(branch, line, true);
}

static void injectTrojanBranchFinish(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelCloseFrom(fallback->fallback, line);
}

static void injectTrojanPause(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelHoldPressure(fallback->fallback, line, true);
}

static void fixtureSetupUnselected(trojanserver_fallback_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->node = tunnelCreate(NULL, sizeof(trojanserver_tstate_t), sizeof(trojanserver_lstate_t));
    twfRequire(fixture->node != NULL, "failed to create the TrojanServer tunnel");
    tunnelBind(fixture->prev, fixture->node);
    fixture->node->fnInitU    = trojanserverTunnelUpstreamInit;
    fixture->node->fnFinishU  = trojanserverTunnelUpstreamFinish;
    fixture->node->fnPayloadU      = trojanserverTunnelUpstreamPayload;
    fixture->node->onRetryUpstream = trojanserverFallbackTask;
    fixture->node->fnPayloadD = trojanserverTunnelDownstreamPayload;
    fixture->node->fnEstD     = trojanserverTunnelDownstreamEst;
    fixture->node->onLineCleanup   = trojanserverCleanup;
    fixture->node->onProtocolProgress = trojanserverProgress;

    fixture->fallback.node = fixture->node;
    fallbackFinishCreateBranch(&fixture->fallback);
    tunnelBindDown(fixture->node, fixture->fallback.fallback);

    trojanserver_tstate_t *ts                  = tunnelGetState(fixture->node);
    ts->fallback_tunnel                        = fixture->fallback.fallback;
    ts->fallback_replay_config.delay_ms        = 7;
    ts->fallback_replay_config.jitter_ms       = 0;
    ts->fallback_replay_config.max_batch_bytes = kTrojanServerMaxPendingBytes;
    ts->fallback_replay_config.zero_delay_mode = kFallbackReplayCallerDriven;

    fixture->normal = twfCreateNextTunnel(&fixture->trace);
    tunnelBind(fixture->node, fixture->normal);
    tunnel_t *path[] = {fixture->prev, fixture->fallback.fallback, fixture->normal, fixture->node};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
    fixture->line    = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    fallbackFinishResetScheduledTask();
}

static void fixtureSetup(trojanserver_fallback_fixture_t *fixture)
{
    fixtureSetupUnselected(fixture);
    twfRequire(trojanserverStartFallback(fixture->node, fixture->line, lineGetState(fixture->line, fixture->node)),
               "normal fallback startup reported a terminal result");
}

static void fixtureDestroyClosedLine(trojanserver_fallback_fixture_t *fixture)
{
    twfRequire(! g_fallback_finish_task.pending, "fixture teardown retained a delayed task");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->normal);
    tunnelDestroy(fixture->fallback.fallback);
    tunnelDestroy(fixture->node);
    tunnelDestroy(fixture->prev);
    twfWorkerEnvTeardown(&fixture->env);
}

static void closeFromPreviousOwner(trojanserver_fallback_fixture_t *fixture)
{
    tunnelCloseFrom(fixture->prev, fixture->line);
}

static void releaseOwnerReference(trojanserver_fallback_fixture_t *fixture)
{
    twfRequireEqualU32(twfLineRefCount(fixture->line), 1, "TrojanServer close retained an unexpected line reference");
    requireTrojanStateZero(&fixture->fallback, fixture->line);
    twfReleaseObservedLine(fixture->line);
    fixture->line = NULL;
}

static void caseNoPendingPayload(void)
{
    twfSetCase("TrojanServer fallback Finish without pending payload");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);

    closeFromPreviousOwner(&fixture);
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback did not receive one Finish");
    twfRequireEqualU32(fixture.fallback.payload_calls, 0, "empty fallback close delivered payload");
    twfRequireEqualText(fixture.trace.seq, "", "upstream Finish reflected toward its sender");
    twfRequireLineStateZeroed(
        fixture.line, fixture.node, "TrojanServer state was not destroyed before fallback Finish");

    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void casePendingFifoFlushAndDeadTask(void)
{
    twfSetCase("TrojanServer pending fallback FIFO flushes before owner destruction");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    trojanserver_lstate_t *ls = lineGetState(fixture.line, fixture.node);

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "one")),
               "first fallback payload was rejected");
    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "-two")),
               "second fallback payload was rejected");
    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "-three")),
               "third fallback payload was rejected");
    twfRequire(g_fallback_finish_task.pending, "fallback delay did not retain one task");

    closeFromPreviousOwner(&fixture);
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "pending fallback payload was not coalesced");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "one-two-three", "fallback FIFO order changed during close");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback Finish was not settled exactly once");
    twfRequireEqualText(fixture.trace.seq, "", "fallback close reflected an event toward its sender");

    twfRequire(! lineIsAlive(fixture.line) && g_fallback_finish_task.pending,
               "owner Finish must retire the line before the pending task settles");
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "settling the dead line's task repeated final replay");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "settling the dead line's task repeated Finish");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseReentrantNonterminalCallbacksAreAbsorbed(void)
{
    twfSetCase("TrojanServer re-entrant nonterminal fallback callbacks are absorbed");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectTrojanNonterminal;
    trojanserver_lstate_t *ls              = lineGetState(fixture.line, fixture.node);

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "final")),
               "fallback payload was rejected");
    const uint32_t recycled_before_close = twfRecycleCount();
    closeFromPreviousOwner(&fixture);

    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "final fallback payload was not delivered");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback did not receive its final Finish");
    twfRequireEqualU32(twfRecycleCount(),
                       recycled_before_close + 2,
                       "the final and re-entrant fallback Payload buffers were not recycled");
    twfRequireEqualText(fixture.trace.seq, "", "re-entrant fallback callback reached the finished previous side");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "TrojanServer state survived the final fallback Finish");

    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseReentrantBranchFinishIsAbsorbed(void)
{
    twfSetCase("TrojanServer fallback Finish during final payload is absorbed");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectTrojanBranchFinish;
    trojanserver_lstate_t *ls              = lineGetState(fixture.line, fixture.node);

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "final")),
               "fallback payload was rejected");
    closeFromPreviousOwner(&fixture);

    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "final fallback payload was not delivered");
    twfRequireEqualU32(fixture.fallback.finish_calls, 0, "fallback received a reflected second Finish");
    twfRequireEqualText(fixture.trace.seq, "", "re-entrant fallback Finish reached the finished previous side");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "TrojanServer state survived branch Finish absorption");

    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseOrdinaryDelayedBatchWaitsForResume(void)
{
    twfSetCase("TrojanServer delayed fallback batch stays ordered through repeated advisory Pause Resume");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectTrojanPause;
    trojanserver_lstate_t *ls              = lineGetState(fixture.line, fixture.node);

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "one")),
               "first delayed fallback payload was rejected");
    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "-two")),
               "second delayed fallback payload was rejected");
    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "-three")),
               "third delayed fallback payload was rejected");
    twfRequire(g_fallback_finish_task.pending, "delayed fallback batch did not schedule one task");
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "first batch did not coalesce");
    twfRequireEqualText((const char *) fixture.fallback.received, "one-two-three", "delayed batch lost FIFO order");
    twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true), "first Pause was not relayed");
    twfRequire(! g_fallback_finish_task.pending, "drained fallback batch scheduled an empty task");

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "held")),
               "paused fallback payload was rejected instead of retained");
    twfRequire(g_fallback_finish_task.pending, "Pause stopped scheduling of retained fallback bytes");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "fallback intentional delay was skipped");
    fallbackFinishDriveDelayedTask();
    twfRequire(fixture.fallback.payload_calls == 1 && ! g_fallback_finish_task.pending,
               "a due batch ran through Pause or retried its timer");
    tunnelReleaseInput(fixture.fallback.fallback, fixture.line, true);
    twfRequireEqualU32(fixture.fallback.payload_calls, 2, "Resume did not release a due batch");
    twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true),
               "the second write's Pause escaped the local hold");
    tunnelReleaseInput(fixture.fallback.fallback, fixture.line, true);
    twfRequire(! tunnelConsumerPaused(fixture.prev, fixture.line, true),
               "last-write release did not resume the source exactly once");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "one-two-threeheld", "retained fallback bytes changed ordering");

    closeFromPreviousOwner(&fixture);
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback was not finished after delayed batch test");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseZeroDelayIsInlineAndRetainedBytesDoNotOvertake(void)
{
    twfSetCase("TrojanServer zero-delay fallback is inline without FIFO overtaking");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    ((trojanserver_tstate_t *) tunnelGetState(fixture.node))->fallback_replay_config.delay_ms = 0;
    fixture.fallback.inject_during_payload                                                    = injectTrojanPause;
    trojanserver_lstate_t *ls = lineGetState(fixture.line, fixture.node);

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "inline")),
               "zero-delay fallback payload was rejected");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "zero-delay fallback Payload was not delivered inline");
    twfRequire(! g_fallback_finish_task.pending, "zero-delay inline fallback admitted a delayed task");
    twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true), "inline fallback Pause was not forwarded");
    twfRequire(lineIsAlive(fixture.line), "inline fallback Pause unexpectedly closed the line");

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "-held")),
               "admitted zero-delay fallback payload was rejected");
    twfRequire(! g_fallback_finish_task.pending, "paused zero-delay fallback scheduled payload");
    twfRequireEqualU32(fixture.fallback.payload_calls, 2, "paused zero-delay fallback stranded admitted bytes");

    tunnelReleaseInput(fixture.fallback.fallback, fixture.line, true);
    twfRequire(! tunnelConsumerPaused(fixture.prev, fixture.line, true),
               "zero-delay fallback retained pressure after release");
    twfRequire(! g_fallback_finish_task.pending, "zero-delay Resume created an unnecessary drain");

    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "-later")),
               "new zero-delay fallback payload was rejected");
    twfRequireEqualU32(fixture.fallback.payload_calls, 3, "new zero-delay payload was not delivered inline");
    twfRequire(! g_fallback_finish_task.pending, "zero-delay callback left an independent drain");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "inline-held-later", "zero-delay retained FIFO order changed");

    closeFromPreviousOwner(&fixture);
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback was not finished after zero-delay test");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void injectTrojanNestedInput(fallback_finish_fixture_t *fallback, line_t *line)
{
    if (fallback->payload_calls == 1)
    {
        tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-two"));
        tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-three"));
        twfRequireEqualU32(fallback->payload_calls, 1, "nested input recursively entered the active Payload");
    }
    else if (fallback->payload_calls == 2)
    {
        twfRequireEqualText((const char *) fallback->received, "one-two", "pump merged distinct nested entries");
        tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-four"));
        twfRequireEqualU32(fallback->payload_calls, 2, "second nested input recursively entered the pump");
    }
    else if (fallback->payload_calls == 3)
    {
        twfRequireEqualText((const char *) fallback->received, "one-two-three", "later input overtook older input");
    }
}

static void caseNestedZeroDelayInputDrainsSynchronously(void)
{
    twfSetCase("TrojanServer zero-delay nested input drains FIFO one entry at a time before return");
    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    ((trojanserver_tstate_t *) tunnelGetState(fixture.node))->fallback_replay_config.delay_ms = 0;
    fixture.fallback.inject_during_payload                                                    = injectTrojanNestedInput;

    tunnelUpstreamPayload(fixture.node, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "one"));
    twfRequireEqualU32(fixture.fallback.payload_calls, 4, "nested zero-delay input escaped the synchronous pump");
    twfRequireEqualText((const char *) fixture.fallback.received, "one-two-three-four", "nested FIFO changed");
    twfRequire(! g_fallback_finish_task.pending, "nested zero-delay input scheduled an asynchronous drain");
    closeFromPreviousOwner(&fixture);
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void injectTrojanInitInput(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-init"));
    twfRequireEqualU32(fallback->payload_calls, 0, "fallback drained before Init returned");
}

static void injectTrojanPauseInput(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-pause"));
    twfRequireEqualU32(fallback->payload_calls, 0, "fallback drained before Pause returned");
}

static void startFallbackWithProbe(trojanserver_fallback_fixture_t *fixture, bool independent)
{
    sbuf_t *probe = fallbackFinishMakePayload(fixture->env.pool, "probe");
    if (independent)
    {
        trojanserver_lstate_t *ls = lineGetState(fixture->line, fixture->node);
        twfRequire(bufferreaderTryPush(&ls->reader, &probe, kTrojanServerMaxWireBytes),
                   "could not retain the root transcript");
        const bool ready = trojanserverStartFallback(fixture->node, fixture->line, ls);
        twfRequire(ready == (fixture->fallback.finish_calls == 0),
                   "independent fallback startup lost the close result from Init or Pause");
    }
    else
        tunnelNextUpstreamPayload(fixture->prev, fixture->line, probe);
}

static void caseZeroDelayStartupPreservesFifo(bool independent)
{
    twfSetCase(independent ? "TrojanServer independent startup merges input received during Init and Pause"
                           : "TrojanServer busy slot delivers Init and Pause input after its transcript");
    trojanserver_fallback_fixture_t fixture;
    fixtureSetupUnselected(&fixture);
    ((trojanserver_tstate_t *) tunnelGetState(fixture.node))->fallback_replay_config.delay_ms = 0;
    fixture.fallback.inject_during_init                                                       = injectTrojanInitInput;
    fixture.fallback.inject_on_held_init                                                      = injectTrojanPauseInput;
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    startFallbackWithProbe(&fixture, independent);
    twfRequireEqualU32(fixture.fallback.payload_calls, independent ? 1 : 3, "unexpected startup batch count");
    twfRequireEqualText((const char *) fixture.fallback.received, "probe-init-pause", "startup input overtook replay");
    twfRequire(! g_fallback_finish_task.pending, "zero-delay startup scheduled a task");
    closeFromPreviousOwner(&fixture);
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseSourceCloseDuringStartup(void)
{
    for (unsigned root = 0; root < 2; ++root)
        for (unsigned during_pause = 0; during_pause < 2; ++during_pause)
        {
            twfSetCase(root ? "root close cancels unfinished Init with or without a receiver hold"
                            : "reverse Est closes the source after the submitted branch Init");
            trojanserver_fallback_fixture_t fixture;
            fixtureSetupUnselected(&fixture);
            fixture.prev->fnEstD = fallbackFinishOwnerClosesOnEst;
            if (during_pause)
            {
                tunnelHoldPressure(fixture.prev, fixture.line, false);
                fixture.fallback.inject_on_held_init = fallbackFinishBranchEst;
            }
            else
                fixture.fallback.inject_during_init = fallbackFinishBranchEst;

            startFallbackWithProbe(&fixture, root);
            twfRequire(! lineIsAlive(fixture.line), "source close during startup left its line alive");
            twfRequireEqualU32(fixture.fallback.init_calls, 1, "fallback Init count changed");
            const bool flushed = ! root;
            twfRequireEqualU32(fixture.fallback.payload_calls, flushed, "startup close used the wrong Init barrier");
            if (flushed)
                twfRequireEqualText((const char *) fixture.fallback.received, "probe", "Pause close lost transcript");
            twfRequireEqualU32(fixture.fallback.finish_calls, 1, "startup close did not finish exactly once");
            twfRequireLineStateZeroed(fixture.line, fixture.node, "outer pump revived closed fallback state");
            twfRequire(g_fallback_finish_task.pending == ! root,
                       "startup dispatched the delayed task at the wrong barrier");
            if (g_fallback_finish_task.pending)
                fallbackFinishDriveDelayedTask();
            twfRequireEqualText(fixture.trace.seq, "e", "startup close returned another event to the source after Est");
            releaseOwnerReference(&fixture);
            fixtureDestroyClosedLine(&fixture);
        }
}

static void caseSourceCloseDuringPayload(void)
{
    for (unsigned delayed = 0; delayed < 2; ++delayed)
    {
        twfSetCase("TrojanServer fallback dispatch stops after the source closes during Payload");
        trojanserver_fallback_fixture_t fixture;
        fixtureSetup(&fixture);
        ((trojanserver_tstate_t *) tunnelGetState(fixture.node))->fallback_replay_config.delay_ms = delayed ? 7 : 0;
        fixture.prev->fnEstD                   = fallbackFinishOwnerClosesOnEst;
        fixture.fallback.inject_during_payload = fallbackFinishBranchEst;
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "final"));
        if (delayed)
        {
            twfRequire(lineIsAlive(fixture.line) && g_fallback_finish_task.pending, "delayed replay ran inline");
            fallbackFinishDriveDelayedTask();
        }
        twfRequire(! lineIsAlive(fixture.line), "source close during Payload left its line alive");
        twfRequireEqualText(fixture.trace.seq, "e", "Payload close returned another event to the source after Est");
        twfRequireEqualU32(fixture.fallback.payload_calls, 1, "nested close replayed a transferred buffer");
        twfRequireEqualU32(fixture.fallback.finish_calls, 1, "nested close did not settle branch Finish");
        twfRequireLineStateZeroed(fixture.line, fixture.node, "dispatch resumed a destroyed fallback state");
        twfRequire(! g_fallback_finish_task.pending, "closed dispatch left a pending task");
        releaseOwnerReference(&fixture);
        fixtureDestroyClosedLine(&fixture);
    }
}

static void caseAlreadyPausedCloseFlushesLocalBatch(void)
{
    twfSetCase("TrojanServer close flushes fallback bytes despite advisory Pause");

    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    trojanserver_lstate_t *ls = lineGetState(fixture.line, fixture.node);

    tunnelHoldPressure(fixture.fallback.fallback, fixture.line, true);
    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "discard")),
               "paused fallback payload was not retained locally");
    closeFromPreviousOwner(&fixture);

    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "Pause discarded the final fallback batch");
    twfRequireEqualText((const char *) fixture.fallback.received, "discard", "final fallback bytes changed");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "paused fallback was not finished exactly once");
    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

#if WW_HAVE_SPLICE
#include <unistd.h>

static void captureSpliceFallback(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    if (sbufIsSplice(buf))
    {
        buffer_pool_t *pool     = lineGetBufferPool(line);
        sbuf_t        *ordinary = bufferpoolGetBestFit(pool, sbufGetLength(buf), bufferpoolGetLargeBufferPadding(pool));
        buf                     = sbufSpliceMaterializeToBuffer(buf, ordinary, pool);
    }
    fallbackFinishFallbackPayload(t, line, buf);
}

static void caseMixedSpliceFinalBatch(void)
{
    for (unsigned paused = 0; paused < 2; ++paused)
    {
        twfSetCase("TrojanServer mixed private-pipe fallback batch settles during source shutdown");
        trojanserver_fallback_fixture_t fixture;
        fixtureSetup(&fixture);
        fixture.fallback.fallback->fnPayloadU  = captureSpliceFallback;
        fixture.fallback.inject_during_payload = injectTrojanNonterminal;
        trojanserver_lstate_t *ls              = lineGetState(fixture.line, fixture.node);
        sbuf_t                *pipe            = bufferpoolGetSpliceBuffer(fixture.env.pool);
        twfRequire(pipe != NULL, "private pipe checkout failed");
        const uint8_t  prefix[] = "private-pipe-prefix";
        const uint32_t count    = sizeof(prefix) - 1;
        twfRequire(write(sbufSpliceMetadata(pipe).pipefd[1], prefix, count) == count, "small pipe write failed");
        pipe->capacity = pipe->initial_headroom + count;
        sbufSetLength(pipe, count);
        twfRequire(trojanserverSendFallbackPayload(fixture.node, fixture.line, ls, pipe), "pipe fallback rejected");
        const uint32_t large_size = kTestLargeBufferSize + 17;
        sbuf_t        *large      = bufferpoolGetBestFit(fixture.env.pool, large_size, 0);
        memset(sbufGetMutablePtr(large), 'B', large_size);
        sbufSetLength(large, large_size);
        twfRequire(trojanserverSendFallbackPayload(fixture.node, fixture.line, ls, large), "large fallback rejected");
        if (paused)
            tunnelHoldPressure(fixture.fallback.fallback, fixture.line, true);
        closeFromPreviousOwner(&fixture);
        twfRequire(fixture.fallback.payload_calls == 1, "source Finish lost or split the final batch");
        twfRequire(fixture.fallback.finish_calls == 1, "mixed fallback Finish not settled once");
        twfRequire(fixture.fallback.received_total_len == count + large_size, "mixed final batch truncated");
        twfRequire(memcmp(fixture.fallback.received_prefix, prefix, count) == 0, "private prefix changed");
        for (unsigned i = 0; i < kFallbackFinishCaptureSpan; ++i)
            twfRequire(fixture.fallback.received_suffix[i] == 'B', "large fallback suffix changed");
        twfRequireEqualText(fixture.trace.seq, "", "final batch reflected a callback");
        fallbackFinishDriveDelayedTask();
        releaseOwnerReference(&fixture);
        fixtureDestroyClosedLine(&fixture);
    }
}
#endif

static void caseCanceledTaskLeavesCleanupWithOwner(void)
{
    twfSetCase("TrojanServer quiesced fallback task leaves its represented FIFO for owner cleanup");
    trojanserver_fallback_fixture_t fixture;
    fixtureSetup(&fixture);
    trojanserver_lstate_t *ls = lineGetState(fixture.line, fixture.node);
    twfRequire(trojanserverSendFallbackPayload(
                   fixture.node, fixture.line, ls, fallbackFinishMakePayload(fixture.env.pool, "pending")),
               "fallback enqueue failed");
    twfRequire(g_fallback_finish_task.pending, "no task to cancel");
    // The production submission uses no cancellation callback. Quiescence
    // releases its physical reference without running owner-affine state work.
    line_t *task_line = g_fallback_finish_task.line;
    memoryZero(&g_fallback_finish_task, sizeof(g_fallback_finish_task));
    lineUnref(task_line);
    closeFromPreviousOwner(&fixture);
    twfRequire(fixture.fallback.payload_calls == 1 && fixture.fallback.finish_calls == 1,
               "canceled task lost the owner-controlled final batch");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

int main(void)
{
    caseNoPendingPayload();
    casePendingFifoFlushAndDeadTask();
    caseReentrantNonterminalCallbacksAreAbsorbed();
    caseReentrantBranchFinishIsAbsorbed();
    caseOrdinaryDelayedBatchWaitsForResume();
    caseZeroDelayIsInlineAndRetainedBytesDoNotOvertake();
    caseNestedZeroDelayInputDrainsSynchronously();
    caseSourceCloseDuringStartup();
    caseZeroDelayStartupPreservesFifo(false);
    caseZeroDelayStartupPreservesFifo(true);
    caseSourceCloseDuringPayload();
    caseAlreadyPausedCloseFlushesLocalBatch();
    caseCanceledTaskLeavesCleanupWithOwner();
#if WW_HAVE_SPLICE
    caseMixedSpliceFinalBatch();
#endif

    printf("trojanserver_fallback_finish_lifetime_test: all cases passed\n");
    return 0;
}
