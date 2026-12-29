#pragma once

/* Shared VLESS/VMess node regressions. Each runner supplies protocol aliases and
 * a real WW input cursor for transcript storage;
 * these cases invoke actual node callbacks and StartFallback integration.
 * Both nodes borrow the normal line created and retired by this fixture.
 * Covers initial and delayed FIFO replay, reentry, Finish direction, task refusal,
 * and state retirement. CTest entries are declared by the two including suites. */

#include "fixtures/protocols/fallback_finish_lifetime_fixture.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"

enum
{
    kTestLargeBufferSize = 64 * 1024
};

typedef struct fallback_server_fixture_s
{
    twf_worker_env_t          env;
    tunnel_chain_t           *chain;
    twf_trace_t               trace;
    fallback_finish_fixture_t fallback;
    tunnel_t                 *prev;
    tunnel_t                 *node;
    line_t                   *line;
} fallback_server_fixture_t;

static void requireServerStateZero(fallback_finish_fixture_t *fallback, line_t *line)
{
    twfRequireLineStateZeroed(line, fallback->node, "fallback server state survived fallback Finish");
}

static void injectServerNonterminal(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnel_t *branch = fallback->fallback;
    tunnelPrevDownstreamPayload(branch, line, fallbackFinishMakePayload(lineGetBufferPool(line), "reply"));
    tunnelPrevDownstreamEst(branch, line);
    tunnelHoldPressure(branch, line, true);
    tunnelReleaseInput(branch, line, true);
}

static void injectServerBranchFinish(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelCloseFrom(fallback->fallback, line);
}

static void injectServerPause(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelHoldPressure(fallback->fallback, line, true);
}

/* The fixture creates this owned normal line; both protocol nodes borrow it. */
/* Seed only the server parser. The protocol-specific admission tests own
 * credential setup. Attachment and fallback selection use real dispatch. */
static void fixtureServerInit(tunnel_t *t, line_t *line)
{
    fallbackServerLinestateInitialize(lineGetState(line, t), t, line, kFallbackServerLineKindClient);
}

static void fixtureSetupUnselected(fallback_server_fixture_t *fixture, uint32_t delay_ms)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev         = twfCreatePrevTunnel(&fixture->trace);
    fixture->node         = tunnelCreate(NULL, sizeof(fallback_server_tstate_t), sizeof(fallback_server_lstate_t));
    twfRequire(fixture->node != NULL, "failed to create the fallback server tunnel");
    tunnelBind(fixture->prev, fixture->node);
    fixture->node->fnInitU    = fixtureServerInit;
    fixture->node->fnFinishU  = fallbackServerTunnelUpstreamFinish;
    fixture->node->fnPayloadU = fallbackServerTunnelUpstreamPayload;
    fixture->node->onRetryUpstream = fallbackServerTask;
    fixture->node->fnPayloadD = fallbackServerTunnelDownstreamPayload;
    fixture->node->fnEstD     = fallbackServerTunnelDownstreamEst;
    fixture->node->onLineCleanup   = fallbackServerCleanup;

    fixture->fallback.node = fixture->node;
    fallbackFinishCreateBranch(&fixture->fallback);
    tunnelBindDown(fixture->node, fixture->fallback.fallback);

    fallback_server_tstate_t *ts = tunnelGetState(fixture->node);
    ts->fallback_tunnel          = fixture->fallback.fallback;
    ts->fallback_replay_config   = (fallback_replay_config_t) {.delay_ms = delay_ms};

    fixture->chain =
        twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->node, fixture->fallback.fallback}, 3, false);
    fixture->line = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    fallbackFinishResetScheduledTask();
}

static void selectServerFallback(void *userdata)
{
    fallback_server_fixture_t *fixture = userdata;
    twfRequire(fallbackServerStartFallback(fixture->node, fixture->line), "fallback branch did not initialize");
}

static void fixtureSetupWithDelay(fallback_server_fixture_t *fixture, uint32_t delay_ms)
{
    fixtureSetupUnselected(fixture, delay_ms);
    fallbackFixtureTurn(fixture->node, fixture->line, selectServerFallback, fixture);
}

static void fixtureSetup(fallback_server_fixture_t *fixture)
{
    fixtureSetupWithDelay(fixture, 7);
}

static void fixtureDestroyClosedLine(fallback_server_fixture_t *fixture)
{
    twfRequire(! g_fallback_finish_task.pending, "fixture teardown retained a delayed task");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->fallback.fallback);
    tunnelDestroy(fixture->node);
    tunnelDestroy(fixture->prev);
    twfWorkerEnvTeardown(&fixture->env);
}

static void closeFromPreviousOwner(fallback_server_fixture_t *fixture)
{
    tunnelCloseFrom(fixture->prev, fixture->line);
}

static void releaseOwnerReference(fallback_server_fixture_t *fixture)
{
    twfRequireEqualU32(
        twfLineRefCount(fixture->line), 1, "fallback server close retained an unexpected line reference");
    requireServerStateZero(&fixture->fallback, fixture->line);
    twfReleaseObservedLine(fixture->line);
    fixture->line = NULL;
}

static void caseNoPendingPayload(void)
{
    twfSetCase("fallback server fallback Finish without pending payload");

    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);

    closeFromPreviousOwner(&fixture);
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback did not receive one Finish");
    twfRequireEqualU32(fixture.fallback.payload_calls, 0, "empty fallback close delivered payload");
    twfRequireEqualText(fixture.trace.seq, "", "upstream Finish reflected toward its sender");
    twfRequireLineStateZeroed(
        fixture.line, fixture.node, "fallback server state was not destroyed before fallback Finish");

    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void casePendingFifoFlushAndDeadTask(void)
{
    twfSetCase("fallback server pending fallback FIFO flushes before owner destruction");

    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "one"));
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "-two"));
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "-three"));
    twfRequire(g_fallback_finish_task.pending, "fallback delay did not retain one task");

    closeFromPreviousOwner(&fixture);
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "pending fallback payload was not coalesced");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "one-two-three", "fallback FIFO order changed during close");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback Finish was not settled exactly once");
    twfRequireEqualText(fixture.trace.seq, "", "fallback close reflected an event toward its sender");

    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseReentrantNonterminalCallbacksAreAbsorbed(void)
{
    twfSetCase("fallback server re-entrant nonterminal fallback callbacks are absorbed");

    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectServerNonterminal;

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "final"));
    const uint32_t recycled_before_close = twfRecycleCount();
    closeFromPreviousOwner(&fixture);

    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "final fallback payload was not delivered");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback did not receive its final Finish");
    twfRequireEqualU32(twfRecycleCount(),
                       recycled_before_close + 2,
                       "the final and re-entrant fallback Payload buffers were not recycled");
    twfRequireEqualText(fixture.trace.seq, "", "re-entrant fallback callback reached the finished previous side");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "fallback server state survived the final fallback Finish");

    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseReentrantBranchFinishIsAbsorbed(void)
{
    twfSetCase("fallback server fallback Finish during final payload is absorbed");

    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectServerBranchFinish;

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "final"));
    closeFromPreviousOwner(&fixture);

    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "final fallback payload was not delivered");
    twfRequireEqualU32(fixture.fallback.finish_calls, 0, "fallback received a reflected second Finish");
    twfRequireEqualText(fixture.trace.seq, "", "re-entrant fallback Finish reached the finished previous side");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "fallback server state survived branch Finish absorption");

    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseOrdinaryDelayedBatchWaitsForResume(void)
{
    twfSetCase("fallback server delayed fallback waits for permission and last-write feedback");

    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectServerPause;

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "one"));
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "-two"));
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "-three"));
    twfRequire(g_fallback_finish_task.pending, "delayed fallback batch did not schedule one task");
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "first batch did not coalesce");
    twfRequireEqualText((const char *) fixture.fallback.received, "one-two-three", "delayed batch lost FIFO order");
    twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true), "first Pause was not relayed");
    twfRequire(! g_fallback_finish_task.pending, "empty fallback batch scheduled another payload");

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "held"));
    twfRequire(! g_fallback_finish_task.pending && tunnelReceiverPayloadPending(fixture.node, fixture.line, true),
               "the last handoff admitted a second batch while waiting for feedback");
    tunnelReleaseInput(fixture.fallback.fallback, fixture.line, true);
    twfRequire(g_fallback_finish_task.pending, "a held upload did not start its delay after replay");
    tunnelHoldPressure(fixture.fallback.fallback, fixture.line, true);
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

static void injectNestedPayload(fallback_finish_fixture_t *fallback, line_t *line)
{
    const uint32_t calls            = fallback->payload_calls;
    fallback->inject_during_payload = NULL;
    // Model an independent producer targeting the server's upstream input during the branch callback.
    tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-held"));
    twfRequireEqualU32(fallback->payload_calls, calls, "nested fallback input recursed into branch Payload");
}

static void injectPauseAndNestedPayload(fallback_finish_fixture_t *fallback, line_t *line)
{
    injectServerPause(fallback, line);
    injectNestedPayload(fallback, line);
}

static void blockAndInjectNestedPayload(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelHoldUpstreamInput(fallback->fallback, line);
    injectNestedPayload(fallback, line);
}

static void caseZeroDelayQueuedInput(bool block)
{
    twfSetCase(block ? "blocked fallback receives queued input before Finish"
                     : "zero-delay fallback forwards queued input on delivery through advisory Pause");
    fallback_server_fixture_t fixture;
    fixtureSetupWithDelay(&fixture, 0);
    fixture.fallback.inject_during_payload = block ? blockAndInjectNestedPayload : injectPauseAndNestedPayload;

    // The server's first send returns before its queued input can arrive.
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "inline"));
    twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true), "fallback Pause was not forwarded");
    twfRequireEqualU32(fixture.fallback.payload_calls, block ? 1 : 2, "queued upload missed its first eligible turn");
    twfRequire(tunnelReceiverPayloadPending(fixture.fallback.fallback, fixture.line, true) == block &&
                   ! g_fallback_finish_task.pending && wloopProcessEvents(fixture.env.loop, 0) == 0,
               "queued input started an extra fallback drain");
    closeFromPreviousOwner(&fixture);
    if (block)
    {
        twfRequire(lineIsAlive(fixture.line) && ! fixture.fallback.finish_calls, "Finish overtook blocked input");
        tunnelReleaseUpstreamInput(fixture.fallback.fallback, fixture.line);
    }
    twfRequireEqualText((const char *) fixture.fallback.received, "inline-held", "queued fallback input changed");
    twfRequireEqualU32(fixture.fallback.payload_calls, 2, "queued input did not arrive exactly once");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback Finish count changed");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseZeroDelayWithoutBacklogDoesNotSchedule(void)
{
    twfSetCase("zero-delay fallback without retained input completes inline");
    fallback_server_fixture_t fixture;
    fixtureSetupWithDelay(&fixture, 0);
    tunnelUpstreamPayload(fixture.node, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "inline"));
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "zero-delay fallback did not complete inline");
    twfRequireEqualText((const char *) fixture.fallback.received, "inline", "inline fallback changed bytes");
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) == 0 && ! g_fallback_finish_task.pending,
               "zero-delay fallback without backlog scheduled a task");
    closeFromPreviousOwner(&fixture);
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseAlreadyPausedCloseFlushesLocalBatch(void)
{
    twfSetCase("fallback server close flushes an accepted batch through advisory Pause");

    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);

    tunnelHoldPressure(fixture.fallback.fallback, fixture.line, true);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "final"));
    closeFromPreviousOwner(&fixture);

    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "close discarded accepted fallback bytes during Pause");
    twfRequireEqualText((const char *) fixture.fallback.received, "final", "close changed the accepted final batch");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "paused fallback was not finished exactly once");
    fallbackFinishDriveDelayedTask();
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static input_result_t admitTranscript(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    discard line;
    twfRequire(inputStream(input) != NULL, "raw transcript requires a stream");
    return kInputReady;
}

static void retainInitialTranscript(fallback_server_fixture_t *fixture)
{
    /* Simulate the undecided parser through two deliveries. The server's
     * production handler takes over after the route has been selected. */
    fixture->node->fnPayloadU = admitTranscript;
    tunnelNextUpstreamPayload(fixture->prev, fixture->line, fallbackFinishMakePayload(fixture->env.pool, "prefix"));
    tunnelNextUpstreamPayload(fixture->prev, fixture->line, fallbackFinishMakePayload(fixture->env.pool, "-tail"));
    fixture->node->fnPayloadU = fallbackServerTunnelUpstreamPayload;
    twfRequire(tunnelInputBytes(fixture->node, fixture->line, true) == 11, "trial transcript was consumed");
}

static void injectInputDuringInit(fallback_finish_fixture_t *fallback, line_t *line)
{
    tunnelUpstreamPayload(fallback->node, line, fallbackFinishMakePayload(lineGetBufferPool(line), "-init"));
    twfRequireEqualU32(fallback->payload_calls, 0, "fallback replay entered unfinished branch Init");
    twfRequire(! g_fallback_finish_task.pending, "unfinished branch Init scheduled replay");
}

static void selectWithEarlierInput(void *userdata)
{
    fallback_server_fixture_t *fixture = userdata;
    /* A protected root with runnable work queues the selected Init. The
     * earlier upload waits outside the current transcript until we return. */
    tunnelUpstreamPayload(fixture->node, fixture->line, fallbackFinishMakePayload(fixture->env.pool, "-next"));
    selectServerFallback(fixture);
    twfRequire(! fixture->fallback.init_calls && ! fixture->fallback.payload_calls,
               "fallback Init bypassed earlier runnable input");
}

static void caseQueuedInit(void)
{
    twfSetCase("a queued fallback Init accepts the transcript before later input");
    fallback_server_fixture_t fixture;
    fixtureSetupUnselected(&fixture, 0);
    retainInitialTranscript(&fixture);
    fallbackFixtureTurn(fixture.node, fixture.line, selectWithEarlierInput, &fixture);
    twfRequire(fixture.fallback.init_calls == 1 && fixture.fallback.payload_calls == 2,
               "queued fallback Init lost or repeated a handoff");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "prefix-tail-next", "queued Init changed replay order");
    closeFromPreviousOwner(&fixture);
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void refuseAfterNestedInput(fallback_finish_fixture_t *fallback, line_t *line)
{
    injectInputDuringInit(fallback, line);
    tunnelCloseFrom(fallback->fallback, line);
}

static void selectRefusedFallback(void *userdata)
{
    fallback_server_fixture_t *fixture  = userdata;
    const bool                 accepted = fallbackServerStartFallback(fixture->node, fixture->line);
    twfRequire(! g_fallback_finish_task.pending, "refused Init scheduled the initial transcript");
    twfRequire(! accepted, "a sealed fallback branch reported success");
    twfRequire(! tunnelInputHasItem(fixture->node, fixture->line, true), "refused Init retained the transcript");
}

static void caseBranchRefusesInit(uint32_t delay_ms)
{
    twfSetCase("fallback Init queues nested input then refuses the transcript");
    fallback_server_fixture_t fixture;
    fixtureSetupUnselected(&fixture, delay_ms);
    retainInitialTranscript(&fixture);
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    fixture.fallback.inject_on_held_init = refuseAfterNestedInput;
    fallbackFixtureTurn(fixture.node, fixture.line, selectRefusedFallback, &fixture);

    twfRequire(fixture.fallback.init_calls == 1 && ! fixture.fallback.payload_calls && ! fixture.fallback.finish_calls,
               "refused fallback received a replay or a reflected Finish");
    twfRequire(! g_fallback_finish_task.pending, "nested input scheduled replay after branch refusal");
    twfRequire(! lineIsAlive(fixture.line) && ! fixture.line->aborting, "branch refusal failed orderly teardown");
    twfRequireEqualText(fixture.trace.seq, "f", "branch refusal failed to finish the source once");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseInitialTranscriptWithNestedInitAndPayload(void)
{
    twfSetCase("fallback initial transcript precedes nested Init and Payload input");
    fallback_server_fixture_t fixture;
    fixtureSetupUnselected(&fixture, 0);
    retainInitialTranscript(&fixture);
    fixture.fallback.inject_during_init    = injectInputDuringInit;
    fixture.fallback.inject_during_payload = injectNestedPayload;

    fallbackFixtureTurn(fixture.node, fixture.line, selectServerFallback, &fixture);
    twfRequireEqualU32(fixture.fallback.init_calls, 1, "fallback branch Init count changed");
    twfRequireEqualU32(fixture.fallback.payload_calls, 3, "queued nested input did not follow one initial batch");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "prefix-tail-init-held", "initial transcript changed");
    tunnelUpstreamPayload(fixture.node, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "-later"));
    twfRequireEqualU32(fixture.fallback.payload_calls, 4, "later input did not have its own turn");
    twfRequireEqualText((const char *) fixture.fallback.received, "prefix-tail-init-held-later", "nested FIFO changed");
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) == 0 && ! g_fallback_finish_task.pending,
               "empty initial replay scheduled another task");
    closeFromPreviousOwner(&fixture);
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseCloseFromEstAfterInit(void)
{
    twfSetCase("fallback source closes on the Est queued by Init");
    fallback_server_fixture_t fixture;
    fixtureSetupUnselected(&fixture, 0);
    retainInitialTranscript(&fixture);
    fixture.prev->fnEstD                = fallbackFinishOwnerClosesOnEst;
    fixture.fallback.inject_during_init = fallbackFinishBranchEst;

    fallbackFixtureTurn(fixture.node, fixture.line, selectServerFallback, &fixture);
    twfRequire(! lineIsAlive(fixture.line), "source close during Init retained a logically live line");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "source close during Init retained node state");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "owner close lost the initialized fallback transcript");
    twfRequireEqualText((const char *) fixture.fallback.received, "prefix-tail", "queued Est changed replay order");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "unfinished branch did not receive exactly one Finish");
    twfRequireEqualText(fixture.trace.seq, "e", "Init close returned another event to the source after Est");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseCloseDuringHeldInit(void)
{
    twfSetCase("fallback source close on Est flushes a delayed transcript through a held Init");
    fallback_server_fixture_t fixture;
    fixtureSetupUnselected(&fixture, 7);
    retainInitialTranscript(&fixture);
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    fixture.prev->fnEstD                   = fallbackFinishOwnerClosesOnEst;
    fixture.fallback.inject_on_held_init   = fallbackFinishBranchEst;
    fixture.fallback.inject_during_payload = injectServerNonterminal;

    fallbackFixtureTurn(fixture.node, fixture.line, selectServerFallback, &fixture);
    twfRequire(! lineIsAlive(fixture.line), "source close during Pause retained a logically live line");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "source close during Pause retained node state");
    twfRequireEqualU32(fixture.fallback.init_calls, 1, "Pause ran before branch Init");
    twfRequire(fixture.fallback.held_at_init, "branch Init did not inherit receiver pressure");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "queued Est lost delayed fallback bytes");
    twfRequireEqualText((const char *) fixture.fallback.received, "prefix-tail", "queued Est changed replay order");
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "Pause close did not finish the branch once");
    twfRequireEqualText(fixture.trace.seq, "e", "Pause close returned another event to the source after Est");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseDelayedPayloadReentrySchedulesAnotherTurn(void)
{
    twfSetCase("delayed fallback Payload reentry keeps FIFO in a separate turn");
    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.fallback.inject_during_payload = injectNestedPayload;
    tunnelUpstreamPayload(fixture.node, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "first"));
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "delayed nested input ran within the same drain");
    twfRequire(g_fallback_finish_task.pending, "delayed nested input did not schedule another turn");
    twfRequireEqualU32(g_fallback_finish_task.delay_ms, 7, "nested input changed the configured delay");
    tunnelUpstreamPayload(fixture.node, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "-later"));
    fallbackFinishDriveDelayedTask();
    twfRequireEqualU32(fixture.fallback.payload_calls, 2, "delayed nested input did not coalesce");
    twfRequireEqualText((const char *) fixture.fallback.received, "first-held-later", "delayed nested FIFO changed");
    closeFromPreviousOwner(&fixture);
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseScheduleRefusalClosesAndReleasesTranscript(void)
{
    twfSetCase("fallback scheduling refusal aborts the selected stream and settles buffers");
    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);
    g_fallback_finish_task.refuse = true;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "refused"));
    twfRequire(! lineIsAlive(fixture.line) && fixture.line->aborting, "schedule refusal did not abort the stream");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "schedule refusal retained node state");
    twfRequireEqualU32(fixture.fallback.payload_calls, 0, "schedule refusal unexpectedly delivered bytes");
    twfRequireEqualU32(fixture.fallback.finish_calls, 0, "schedule refusal sent a false end to the fallback branch");
    twfRequireEqualText(fixture.trace.seq, "", "schedule refusal sent an orderly Finish to the source");
    twfRequire(! g_fallback_finish_task.pending, "schedule refusal retained a task reference");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void caseSourceCloseDuringPayload(uint32_t delay_ms)
{
    twfSetCase("fallback replay stops when the source closes its line during Payload");
    fallback_server_fixture_t fixture;
    fixtureSetupWithDelay(&fixture, delay_ms);
    fixture.prev->fnEstD                   = fallbackFinishOwnerClosesOnEst;
    fixture.fallback.inject_during_payload = fallbackFinishBranchEst;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "final"));
    if (delay_ms != 0)
    {
        twfRequire(lineIsAlive(fixture.line) && g_fallback_finish_task.pending, "delayed replay ran inline");
        fallbackFinishDriveDelayedTask();
    }
    twfRequire(! lineIsAlive(fixture.line), "source close during Payload left its line alive");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "source close during Payload retained node state");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "source close replayed the final Payload twice");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "source close did not finish the branch exactly once");
    twfRequireEqualText(fixture.trace.seq, "e", "Payload close returned another event to the source after Est");
    twfRequire(! g_fallback_finish_task.pending, "retired state scheduled more replay");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void closeAfterNestedPayload(fallback_finish_fixture_t *fallback, line_t *line)
{
    injectNestedPayload(fallback, line);
    tunnelCloseFrom(fallback->fallback, line);
}

static void caseBranchFinishDuringPayload(uint32_t delay_ms)
{
    twfSetCase("branch Finish during replay prevents a new batch for earlier nested input");
    fallback_server_fixture_t fixture;
    fixtureSetupWithDelay(&fixture, delay_ms);
    fixture.fallback.inject_during_payload = closeAfterNestedPayload;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, fallbackFinishMakePayload(fixture.env.pool, "final"));
    if (delay_ms)
        fallbackFinishDriveDelayedTask();
    twfRequire(! g_fallback_finish_task.pending, "nested input started a timer for a sealed branch");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "nested input reached a closed branch");
    twfRequire(! lineIsAlive(fixture.line), "branch Finish returned before owner line retirement");
    twfRequireLineStateZeroed(fixture.line, fixture.node, "branch Finish retained node state");
    twfRequireEqualU32(fixture.fallback.finish_calls, 0, "branch Finish was reflected toward its sender");
    twfRequireEqualText(fixture.trace.seq, "f", "branch Finish did not retire its previous owner once");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

/* A pending socket write and an explicit producer hold can clear in
 * either order. The fixture completes this write with tunnelResumeInput. */
static input_result_t startBranchWrite(tunnel_t *branch, line_t *line, input_t *input)
{
    discard line;
    if (inputIsRetry(input))
    {
        branch->fnPayloadU = fallbackFinishFallbackPayload;
        return kInputReady;
    }
    inputDrop(input);
    return kInputBlocked;
}

static void caseBlockedLargeReplay(bool finish, bool resume_first)
{
    twfSetCase("a blocked fallback keeps a large due batch charged without polling");
    fallback_server_fixture_t fixture;
    fixtureSetup(&fixture);

    tunnel_t                 *branch = fixture.fallback.fallback;
    if (finish)
        tunnelHoldUpstreamInput(branch, fixture.line);
    else
    {
        // The socket write keeps an older empty handoff ahead of the
        // two replay pieces, even when the explicit hold clears first.
        branch->fnPayloadU = startBranchWrite;
        tunnelUpstreamPayload(branch, fixture.line, bufferpoolGetSmallBuffer(fixture.env.pool));
        tunnelUpstreamPayload(branch, fixture.line, bufferpoolGetSmallBuffer(fixture.env.pool));
        twfRequire(linePayloadParked(fixture.line, true), "earlier branch handoff was not parked");
    }
    const size_t size = kTunnelPayloadHandoffBytes + 13;
    for (size_t remaining = size; remaining;)
    {
        const size_t count = min(remaining, kTunnelPayloadHandoffBytes);
        sbuf_t      *body  = bufferpoolGetBestFit(fixture.env.pool, count, 0);
        sbufSetLength(body, count);
        memorySet(sbufGetMutablePtr(body), 'L', count);
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, body);
        remaining -= count;
    }
    fallbackFinishDriveDelayedTask();
    twfRequire(tunnelInputBytes(fixture.node, fixture.line, true) == size && ! fixture.fallback.payload_calls &&
                   ! wloopDeferPending(&fixture.env.worker.dispatch.wake),
               "blocked branch consumed a delayed batch");
    if (! finish)
    {
        tunnelHoldPressure(branch, fixture.line, true);
        if (resume_first)
            tunnelReleaseUpstreamInput(branch, fixture.line);
        else
            tunnelResumeInput(branch, fixture.line, true);
        twfRequire(fixture.fallback.payload_calls == ! resume_first && ! fixture.fallback.received_total_len &&
                       tunnelRetryPending(fixture.node, fixture.line, true) &&
                       tunnelInputHeld(fixture.node, fixture.line, true) && ! g_fallback_finish_task.pending,
                   "first release resumed a blocked replay or scheduled a second delay");
        twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true),
                   "overlapping pressure leaked through the replay hold");
        if (resume_first)
            tunnelResumeInput(branch, fixture.line, true);
        else
            tunnelReleaseUpstreamInput(branch, fixture.line);
        twfRequire(fixture.fallback.received_total_len == size && fixture.fallback.payload_calls == 3,
                   "large fallback did not resume in bounded pieces");
        twfRequire(! tunnelConsumerPaused(fixture.prev, fixture.line, true), "blocked branch retained its source hold");
    }
    closeFromPreviousOwner(&fixture);
    if (finish)
    {
        twfRequire(lineIsAlive(fixture.line) && ! fixture.fallback.payload_calls && ! fixture.fallback.finish_calls &&
                       tunnelReceiverPayloadPending(fixture.fallback.fallback, fixture.line, true) &&
                       ! lineRunnableEventCount(fixture.line),
                   "blocked branch lost its admitted final batch");
        tunnelReleaseUpstreamInput(fixture.fallback.fallback, fixture.line);
    }
    twfRequire(fixture.fallback.finish_calls == 1 && fixture.fallback.payload_calls == (finish ? 2u : 3u) &&
                   fixture.fallback.received_total_len == size,
               "ordered Finish overtook or repeated a fallback batch");
    releaseOwnerReference(&fixture);
    fixtureDestroyClosedLine(&fixture);
}

static void fallbackReplayRunServerSuite(void)
{
    caseNoPendingPayload();
    casePendingFifoFlushAndDeadTask();
    caseReentrantNonterminalCallbacksAreAbsorbed();
    caseReentrantBranchFinishIsAbsorbed();
    caseOrdinaryDelayedBatchWaitsForResume();
    caseBlockedLargeReplay(false, false);
    caseBlockedLargeReplay(false, true);
    caseBlockedLargeReplay(true, false);
    caseZeroDelayQueuedInput(false);
    caseZeroDelayQueuedInput(true);
    caseZeroDelayWithoutBacklogDoesNotSchedule();
    caseAlreadyPausedCloseFlushesLocalBatch();
    caseInitialTranscriptWithNestedInitAndPayload();
    caseQueuedInit();
    caseBranchRefusesInit(7);
    caseBranchRefusesInit(0);
    caseCloseFromEstAfterInit();
    caseCloseDuringHeldInit();
    caseDelayedPayloadReentrySchedulesAnotherTurn();
    caseScheduleRefusalClosesAndReleasesTranscript();
    caseSourceCloseDuringPayload(0);
    caseSourceCloseDuringPayload(7);
    caseBranchFinishDuringPayload(0);
    caseBranchFinishDuringPayload(7);
}
