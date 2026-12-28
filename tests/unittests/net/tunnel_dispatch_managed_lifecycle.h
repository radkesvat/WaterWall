#pragma once

#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "tunnel_startup.h"

/* Part of waterwall.tunnel_dispatch_unit. The managed fixture supplies
 * A through E, the source retries and a worker that remains live until
 * caseManagedStop. The branch and packet cases use their own chains. */
static input_result_t receiveSequentialUpload(tunnel_t *t, line_t *line, input_t *input)
{
    const managed_slot_t *slot = lineGetState(line, t);
    twfRequire(line == outer_line && slot->phase == kManagedIdle && ! tunnelRetryPending(t, line, true),
               "ordinary delivery inherited a progress retry");
    twfRequireEqualText(events.seq, t == path[kD] ? "p" : "pxr", "upload reached the wrong phase");
    discard receiveManagedReply(t, line, input);
    return kInputReady;
}

static void finishSequentialRelease(tunnel_t *t, line_t *line)
{
    twfRequire(t == path[kC] && line == outer_line && ! tunnelInputReleasing(t, line, true) &&
                   ! tunnelRetryPending(t, line, true),
               "release completion ran on the wrong slot or retained a wait");
    twfRecord(&events, 'r');
}

/* C completes generation before its timer starts the writer. The same
 * function serves both lines, but each slot owns its own phase. */
static void resumeSequential(tunnel_t *t, line_t *line)
{
    twfRequire(t == path[kC] && line == outer_line, "progress entered a different slot or line");
    managed_slot_t *slot = lineGetState(line, t);
    if (slot->phase == kManagedGenerate)
    {
        observeUpstreamProducer(t, line);
        slot->phase = kManagedIdle;
        twfRecord(&events, 'p');
        tunnelNextUpstreamPayload(t, line, payload(line, 'x'));
        twfRequireEqualText(events.seq, "px", "the generator lost its inline forward to D");
        tunnelHoldUpstreamInput(t, line);
        tunnelReleaseInputThen(t, line, true, finishSequentialRelease);
        return;
    }

    twfRequire(slot->phase == kManagedWrite, "the retry entered without work");
    observeUpstreamWriter(t, line);
    slot->phase = kManagedIdle;
    twfRecord(&events, 'w');
    tunnelCloseFrom(t, line);
}

static void yieldWriterFromTimer(wtimer_t *timer)
{
    line_t   *line  = weventGetUserdata(timer);
    tunnel_t *owner = path[kC];
    twfRequire(tunnelDispatchAdmitCallback(line, owner), "timer lost its owner");
    managed_slot_t *slot = lineGetState(line, owner);
    twfRequire(slot->phase == kManagedIdle && ! tunnelRetryPending(owner, line, true),
               "the timer displaced a pending job");
    slot->phase = kManagedWrite;
    twfRecord(&events, 't');
    twfRequire(tunnelYieldWriter(owner, line, true) == kTunnelFlowWaiting, "writer could not request its turn");
}

static void caseManagedSequential(twf_worker_env_t *env)
{
    twfSetCase("one slot generates and later writes with the same retry function");
    tunnel_t *owner        = path[kC];
    owner->onRetryUpstream = resumeSequential;

    owner->fnPayloadU    = receiveSequentialUpload;
    path[kD]->fnPayloadU = receiveSequentialUpload;
    outer_line           = managedLine();
    other_line           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], other_line);

    wloopEnterOperation();
    managed_slot_t *slot = lineGetState(outer_line, owner);
    slot->phase          = kManagedGenerate;
    twfRequire(tunnelYieldUpstreamProducer(owner, outer_line) == kTunnelFlowWaiting, "could not yield the generator");
    twfRequire(tunnelRetryPending(owner, outer_line, true) && ! tunnelRetryPending(owner, outer_line, false) &&
                   ! tunnelRetryPending(owner, other_line, true),
               "a ready generator crossed lines or directions");
    wloopLeaveOperation(env->loop);
    twfRequireEqualText(events.seq, "pxr", "the release did not follow its generator");
    tunnelNextUpstreamPayload(path[kB], outer_line, payload(outer_line, 'o'));
    setConsumerHold(outer_line, true, true);
    twfRequire(tunnelConsumerPaused(owner, outer_line, true) && ! tunnelConsumerPaused(owner, other_line, true),
               "pressure crossed independent lines");
    setConsumerHold(outer_line, true, false);
    twfRequire(! tunnelConsumerPaused(owner, outer_line, true) && managed.produced[true] == 1 &&
                   ! managed.writable[true],
               "ordinary pressure invoked the progress hook");

    // The test's observation reference keeps the timer's line allocated.
    clock_ms        = __real_getHRTimeUs() / 1000U + 1;
    wtimer_t *timer = wtimerAddDeadline(env->loop, yieldWriterFromTimer, 1);
    twfRequire(timer != NULL, "could not arm the independent writer timer");
    weventSetUserData(timer, outer_line);
    clock_ms += 2;
    twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && ! twfComponentTimers(env->loop),
               "the one-shot writer timer did not settle");
    clock_ms = 0;
    wloopUpdateTime(env->loop);
    twfRequireEqualText(events.seq, "pxrotw", "the two jobs did not finish in order");
    twfRequire(managed.produced[true] == 1 && managed.writable[true] == 1 && managed.cleanups == kCount &&
                   lineCanStartWork(other_line, owner) && ! tunnelRetryPending(owner, other_line, true),
               "a self-closing writer lost its cleanup or closed the companion");
    managedDeath(outer_line);
    closeHere(path[kA], other_line);
    managedDeath(other_line);
    outer_line = other_line = NULL;
    owner->onRetryUpstream  = observeUpstreamWriter;

    owner->fnPayloadU    = tunnelDefaultUpstreamPayload;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void selectedWriter(tunnel_t *t, line_t *line)
{
    twfRequire(t == branch.b && tunnelWriteUpstream(t, line) == kTunnelFlowProceed,
               "writable callback entered the wrong slot or wrong selection");
    ++managed.writable[true];
}

static void caseManagedBranch(void)
{
    twfSetCase("managed pressure and writer readiness follow the actual merge input and selected private hop");
    memoryZero(&managed, sizeof(managed));
    branchSetup(true, true);
    branch.b->onRetryUpstream = selectedWriter;
    line_t *a                 = branchOpen(branch.a, false);
    // A reply hold is already in force when X chooses a branch. The
    // selected private path inherits it on attach, including the merge.
    line_t *x = twfObservedLine(branch.x);
    lineSetMark(x, &(line_mark_t) {0});
    tunnelHoldDownstreamInput(branch.x, x);
    tunnelNextUpstreamInit(branch.x, x);
    twfRequire(tunnelConsumerPaused(branch.b, x, false) && tunnelConsumerPaused(branch.prefix, x, false) &&
                   tunnelConsumerPaused(branch.e, x, false) && ! tunnelConsumerPaused(branch.c, a, false) &&
                   ! x->backlog_count,
               "a hold predating Init missed its selected successor or crossed a merge");
    tunnelReleaseDownstreamInput(branch.x, x);
    twfRequire(! tunnelConsumerPaused(branch.e, x, false), "selected successor retained the old hold");
    tunnelHoldUpstreamInput(branch.prefix, x);
    twfRequire(tunnelWriteUpstream(branch.b, x) == kTunnelFlowWaiting &&
                   tunnelWriteUpstream(branch.b, a) == kTunnelFlowProceed,
               "the private hold was missed or reached another branch");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelHoldPressure(branch.e, x, true);
        tunnelHoldPressure(branch.c, a, true);
    }
    tunnelReleaseUpstreamInput(branch.prefix, x);
    twfRequire(! managed.writable[true] && tunnelConsumerPaused(branch.a, a, true) &&
                   tunnelConsumerPaused(branch.x, x, true) && ! a->backlog_count && ! x->backlog_count,
               "local release skipped inherited pressure or created work");
    // A held reply at the merge cannot delay propagation on the upload path.
    tunnelHoldDownstreamInput(branch.b, x);
    tunnelPrevDownstreamPayload(branch.e, x, payload(x, 'x'));
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(branch.e, x);
    twfRequire(! tunnelConsumerPaused(branch.b, x, true) && ! tunnelConsumerPaused(branch.x, x, true) &&
                   tunnelConsumerPaused(branch.a, a, true) && ! managed.writable[true] && x->backlog_count == 1,
               "pressure waited for the reply, crossed lines or ran a callback before return");
    tunnelMakeTransparent(branch.prefix, x);
    wloopLeaveOperation(getCurrentWorkerLoop());
    tunnelReleaseDownstreamInput(branch.b, x);
    tunnelReleaseUpstreamInput(branch.c, a);
    tunnelHoldPressure(branch.e, x, true);
    twfRequire(tunnelConsumerPaused(branch.x, x, true) && ! tunnelConsumerPaused(branch.a, a, true),
               "transparent forwarding mixed up selected branches");
    tunnelReleaseUpstreamInput(branch.e, x);
    twfRequire(! branch.a_events.len && ! strcmp(branch.x_events.seq, "p") && managed.writable[true] == 1 &&
                   ! tunnelConsumerPaused(branch.x, x, true),
               "the selected path lost a wake or sent a pressure event");
    tunnelCloseFrom(branch.a, a);
    tunnelCloseFrom(branch.x, x);
    twfReleaseObservedLine(a);
    twfReleaseObservedLine(x);
    branchDestroy();
}

static void caseManagedPacketOverride(void)
{
    twfSetCase("a packet override on a mixed endpoint stays independent of the normal-line pressure state");
    twf_trace_t left = {0}, right = {0};
    tunnel_t   *owner = twfCreatePrevTunnel(&left);
    tunnel_t   *sink  = twfCreateNextTunnel(&right);

    tunnelBind(owner, sink);
    tunnel_chain_t *chain  = twfChainCreate((tunnel_t *[]) {owner, sink}, 2, true);
    line_t         *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    line_t         *normal = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, packet);
    tunnelNextUpstreamInit(owner, normal);
    tunnelHoldUpstreamInput(sink, normal);
    tunnelHoldUpstreamInput(sink, normal);
    tunnelPacketPrevDownstreamPause(sink, packet);
    tunnelPacketPrevDownstreamResume(sink, packet);
    twfRequire(tunnelConsumerPaused(owner, normal, true) && normal->blocked_inputs == 1 && ! packet->blocked_inputs,
               "packet notifications affected normal pressure");
    tunnelReleaseUpstreamInput(sink, normal);
    tunnelReleaseUpstreamInput(sink, normal);
    twfRequireEqualText(left.seq, "ur", "normal pressure intercepted a packet callback");
    twfRequire(! tunnelConsumerPaused(owner, normal, true) && ! normal->blocked_inputs && ! packet->blocked_inputs,
               "normal release left a gate or sent a packet notification");
    tunnelCloseFrom(owner, normal);
    twfReleaseObservedLine(normal);
    twfRequirePacketHold(packet);
    twfChainDestroy(chain);
    tunnelDestroy(owner);
    tunnelDestroy(sink);
}

/* A startup hold at C protects B's initial byte. A companion completion
 * queues D.Init and releases C in one operation. Even though C's byte is
 * older in dispatch, D must join before it can enter C. */
static void initialManagedByte(tunnel_t *t, line_t *line)
{
    initUp(t, line);
    if (line == outer_line)
        tunnelNextUpstreamPayload(t, line, payload(line, 'x'));
}

static void holdForManagedInit(tunnel_t *t, line_t *line)
{
    if (line != outer_line)
    {
        initUp(t, line);
        return;
    }
    attach(t, line);
    tunnelHoldUpstreamInput(t, line);
}

static void pressureAtManagedInit(tunnel_t *t, line_t *line)
{
    initUp(t, line);
    if (line == outer_line)
        tunnelHoldPressure(t, line, true);
}

static input_result_t openManagedSuccessor(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (line == outer_line)
    {
        twfRequire(tunnelNeighborIsAttached(t, line, true), "release bypassed a queued successor Init");
        tunnelNextUpstreamPayload(t, line, buf);
        return kInputReady;
    }
    lineReuseBuffer(line, buf);
    twfRequire(line == other_line && tunnelDispatchAdmitCallback(outer_line, t), "stale companion result");
    tunnelNextUpstreamInit(t, outer_line);
    twfRequire(outer_line->pending_init == path[kD], "queued setup lost its receiver");
    tunnelReleaseInputThen(
        t, outer_line, true, tunnelOutputSealed(t, outer_line, false) ? rejectStaleRelease : makeTransparent);
    return kInputReady;
}

static void caseManagedInit(void)
{
    path[kB]->fnInitU    = initialManagedByte;
    path[kC]->fnInitU    = holdForManagedInit;
    path[kC]->fnPayloadU = openManagedSuccessor;
    path[kD]->fnInitU    = pressureAtManagedInit;
    path[kE]->fnPayloadU = receiveManagedReply;
    for (unsigned eof = 0; eof < 2; ++eof)
    {
        twfSetCase("managed release waits for Init and transfers a remaining hold to transparent forwarding");
        memoryZero(&managed, sizeof(managed));
        events     = (twf_trace_t) {0};
        outer_line = createLine(path[kA]);
        other_line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], outer_line);
        tunnelNextUpstreamInit(path[kA], other_line);
        if (eof)
            closeHere(path[kA], outer_line);
        tunnelNextUpstreamPayload(path[kA], other_line, payload(other_line, '!'));
        twfRequireEqualText(events.seq, "x", "queued Init lost or repeated the first upload");
        twfRequire(eof ? ! lineIsAlive(outer_line) : tunnelConsumerPaused(path[kA], outer_line, true),
                   "startup revived a closed source or released one before the consumer");
        if (! eof)
        {
            checkTransparent(path[kC], outer_line);
            twfRequire(tunnelConsumerPaused(path[kC], outer_line, true), "transparency forgot the consumer hold");
            tunnelReleaseUpstreamInput(path[kD], outer_line);
            twfRequire(! tunnelConsumerPaused(path[kA], outer_line, true), "startup pressure survived release");
            closeHere(path[kA], outer_line);
        }
        managedDeath(outer_line);
        closeHere(path[kA], other_line);
        managedDeath(other_line);
        outer_line = other_line = NULL;
    }
    path[kB]->fnInitU    = initUp;
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kD]->fnInitU    = initUp;
    path[kE]->fnPayloadU = receiveGroup;
}

static void initStartupGate(tunnel_t *t, line_t *line)
{
    attach(t, line);
    tunnelStartupHold(t, line);
    tunnelNextUpstreamInit(t, line);
}

/* The startup release can transfer a matching consumer hold on empty
 * input, but it cannot clear an unrelated silent block. When the source
 * leaves, its earlier byte still needs the two independent gate wakes. */
static void caseStartupGates(twf_worker_env_t *env)
{
    tunnel_t *owner      = path[kB];
    static twf_payload_gate_t gate;
    owner->fnInitU       = initStartupGate;
    path[kE]->fnPayloadU = receiveManagedReply;
    enum
    {
        kEmpty,
        kQueued,
        kEofBeforeOpen,
        kEofDuringReplay
    };
    for (unsigned mode = kEmpty; mode <= kEofDuringReplay; ++mode)
    {
        twfSetCase("startup replay respects a simultaneous silent block and an independent consumer hold");
        const bool eof       = mode >= kEofBeforeOpen;
        const bool capacity_first = mode != kQueued;
        wloopEnterOperation();
        line_t *line = managedLine();
        twfRequire(tunnelConsumerPaused(path[kA], line, true) && ! line->backlog_count,
                   "the startup hold did not reach the source synchronously in Init");
        if (mode != kEmpty)
            tunnelNextUpstreamPayload(path[kA], line, payload(line, 'x'));
        wloopLeaveOperation(env->loop);
        twfParkPayload(&gate, owner, line, true);
        if (capacity_first)
            setConsumerHold(line, true, true);
        if (mode == kEofBeforeOpen)
            closeHere(path[kA], line);
        twfRequire(tunnelDispatchAdmitCallback(line, owner), "lost startup callback before an earlier upload");
        tunnelStartupOpen(owner, line, true);
        if (! capacity_first)
            setConsumerHold(line, true, true);
        if (mode == kEofDuringReplay)
        {
            twfRequire(tunnelInputReleasing(owner, line, true), "release settled before either gate opened");
            closeHere(path[kA], line);
        }
        twfRequire((mode == kEmpty ? tunnelIsTransparentForLine(owner, line) : lineCanStartWork(line, owner)) &&
                       ! tunnelInputHeld(owner, line, true) &&
                       tunnelInputReleasing(owner, line, true) == (! eof && mode != kEmpty) &&
                       tunnelConsumerPaused(owner, line, true) && line->blocked_inputs == (mode != kEmpty) &&
                       ! events.len,
                   "replay lost a gate or retained a release toward a sealed source");
        requireParkedFlow(env);
        if (capacity_first)
            twfReleasePayload(&gate);
        else
            setConsumerHold(line, true, false);
        twfRequire(eof ? ! lineCanStartWork(line, path[kA]) : tunnelConsumerPaused(path[kA], line, true),
                   "one release cleared the other hold or revived a departed source");
        if (mode == kEmpty)
        {
            checkTransparent(owner, line);
            twfRequire(! line->blocked_inputs && tunnelConsumerPaused(owner, line, true),
                       "an empty replay gate failed to transfer the inherited hold");
        }
        else
            twfRequire(tunnelInputGated(owner, line, true) && lineQueuedPayloadCount(line, true) == 1 && ! events.len,
                       "a single release admitted the upload or let Finish pass it");
        requireParkedFlow(env);
        if (capacity_first)
            setConsumerHold(line, true, false);
        else
            twfReleasePayload(&gate);
        twfRequireEqualText(events.seq, mode == kEmpty ? "" : "x", "startup lost or duplicated the earlier upload");
        twfRequire(eof ? ! lineIsAlive(line) : ! tunnelConsumerPaused(path[kA], line, true),
                   "startup resumed the wrong source");
        if (! eof)
        {
            checkTransparent(owner, line);
            closeHere(path[kA], line);
        }
        twfRequire(managed.cleanups == kCount, "startup release lost or repeated protocol cleanup");
        managedDeath(line);
    }
    owner->payloadAdmissionU = NULL;
    owner->fnInitU       = initUp;
    path[kE]->fnPayloadU = receiveGroup;
}

static void releaseOnEst(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamEst(t, line);
    tunnelReleaseInputThen(t, line, true, rejectStaleRelease);
    tunnelMakeTransparent(t, line);
}

static void pauseAfterHandover(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamEst(t, line);
    // The inherited hold must reach the source through the now transparent relay.
    tunnelHoldPressure(t, line, true);
}

static void caseManagedTakeover(twf_worker_env_t *env)
{
    twfSetCase("transparency transfers inherited pressure and withdraws a local one without calling a stale owner");
    tunnel_t *relay = path[kC];
    for (unsigned writer = 0; writer < 2; ++writer)
    {
        relay->onRetryUpstream = writer ? observeUpstreamWriter : observeUpstreamProducer;
        for (unsigned paused = 0; paused < 2; ++paused)
        {
            line_t *line = managedLine();
            tunnelHoldUpstreamInput(relay, line);
            if (paused)
                setConsumerHold(line, true, true);
            wloopEnterOperation();
            const tunnel_progress_t progress =
                writer ? tunnelYieldWriter(relay, line, true) : tunnelYieldUpstreamProducer(relay, line);
            twfRequire(progress == kTunnelFlowWaiting, "could not request a retry before handover");
            tunnelReleaseInputThen(relay, line, true, rejectStaleRelease);
            twfRequire(tunnelInputReleasing(relay, line, true) && tunnelRetryPending(relay, line, true) &&
                           twfLineRefCount(line) == 2,
                       "the retry or release took an extra line reference");
            tunnelMakeTransparent(relay, line);
            wloopLeaveOperation(env->loop);
            checkTransparent(relay, line);
            twfRequire(tunnelConsumerPaused(path[kA], line, true) == (bool) paused,
                       "transparency lost the source or cleared inherited pressure");
            if (paused)
                setConsumerHold(line, true, false);
            twfRequire(! tunnelConsumerPaused(path[kA], line, true),
                       "the transparent path missed the consumer release");
            twfRequire(! tunnelRetryPending(relay, line, true) && ! tunnelInputReleasing(relay, line, true) &&
                           ! managed.produced[true] && ! managed.writable[true] && ! line->blocked_inputs &&
                           managed.cleanups == 1 && twfLineRefCount(line) == 2,
                       "transparency ran or retained a stale wake");
            closeHere(path[kA], line);
            twfRequire(managed.cleanups == kCount, "the transparent slot ran cleanup twice");
            managedDeath(line);
        }
    }
    relay->onRetryUpstream = observeUpstreamWriter;

    twfSetCase("a new hold propagates through a newly transparent slot");
    relay->fnEstD    = releaseOnEst;
    path[kD]->fnEstD = pauseAfterHandover;
    line_t *line     = managedLine();
    tunnelHoldUpstreamInput(relay, line);
    tunnelPrevDownstreamEst(path[kE], line);
    checkTransparent(relay, line);
    twfRequire(tunnelConsumerPaused(relay, line, true) && tunnelConsumerPaused(path[kA], line, true),
               "handover forgot the newer consumer hold");
    tunnelReleaseUpstreamInput(path[kD], line);
    twfRequire(! tunnelConsumerPaused(path[kA], line, true), "the surviving consumer could not release its hold");
    closeHere(path[kA], line);
    managedDeath(line);
    relay->fnEstD    = tunnelDefaultDownstreamEst;
    path[kD]->fnEstD = tunnelDefaultDownstreamEst;
}

static void caseMissingManagedWake(void)
{
    twfSetCase("a hookless direction can proceed immediately but cannot wait or yield");
    // D has no downstream hook. Leave B's upstream direction unregistered too.
    path[kB]->onRetryUpstream = NULL;
    for (unsigned writer = 0; writer < 2; ++writer)
        for (unsigned yield = 0; yield < 2; ++yield)
        {
            line_t *line = managedLine();
            twfRequire(tunnelProduceUpstream(path[kB], line) == kTunnelFlowProceed &&
                           tunnelWriteDownstream(path[kD], line) == kTunnelFlowProceed && twfLineRefCount(line) == 2,
                       "an immediate check required a hook or subscribed for a wake");
            if (writer)
            {
                if (! yield)
                    tunnelHoldDownstreamInput(path[kC], line);
                const tunnel_progress_t progress =
                    yield ? tunnelYieldWriter(path[kD], line, false) : tunnelWriteDownstream(path[kD], line);
                twfRequire(progress == kTunnelFlowStopped, "writer parked without a wake");
            }
            else
            {
                if (! yield)
                    setConsumerHold(line, true, true);
                const tunnel_progress_t progress =
                    yield ? tunnelYieldUpstreamProducer(path[kB], line) : tunnelProduceUpstream(path[kB], line);
                twfRequire(progress == kTunnelFlowStopped, "producer parked without a wake");
            }
            twfRequireEqualText(abort_order.seq, "BCDEA", "failed wake installation did not force cleanup");
            twfRequire(line->aborting && managed.cleanups == kCount, "missing wake did not abort exactly once");
            managedDeath(line);
        }
    path[kB]->onRetryUpstream = observeUpstreamWriter;
}

static void closeOnPressure(tunnel_t *owner, line_t *line)
{
    twfRequire(tunnelNotified(owner, line, true, kNotifyPressure), "unexpected close notification");
    twfRequire(lineCanStartWork(line, owner) && tunnelConsumerPaused(owner, line, true),
               "pressure decision entered after retirement or with a stale level");
    ++managed.observations;
    tunnelCloseFrom(owner, line);
}

static input_result_t holdAndClose(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    tunnelHoldPressure(t, line, true);
    twfRequire(! lineRunnableEventCount(line) && tunnelConsumerPaused(path[kA], line, true),
               "an inline hold queued an event or missed the active producer");
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static void requireTerminalRetry(tunnel_t *t, line_t *line, bool writer)
{
    twfRequire(! tunnelRetryPending(t, line, true) && managed.producer_stops == (unsigned) ! writer &&
                   managed.writer_stops == (unsigned) writer && ! managed.produced[true] && ! managed.writable[true],
               "output loss did not stop exactly the pending job once");
}

static void caseManagedSeal(twf_worker_env_t *env)
{
    tunnel_t *relay = path[kC];
    twfSetCase("a hold followed by close retires the path without queued pressure");
    path[kE]->fnPayloadU = holdAndClose;
    line_t *line         = managedLine();
    tunnelNextUpstreamPayload(path[kA], line, payload(line, 'x'));
    twfRequire(! line->backlog_count && managed.cleanups == kCount, "closing under pressure retained work");
    managedDeath(line);
    path[kE]->fnPayloadU = receiveGroup;

    for (unsigned writer = 0; writer < 2; ++writer)
    {
        relay->onRetryUpstream                             = writer ? observeUpstreamWriter : observeUpstreamProducer;
        tunnel_progress_t (*attempt)(tunnel_t *, line_t *) = writer ? tunnelWriteUpstream : tunnelProduceUpstream;
        twfSetCase("an admitted job sees permanent output loss while an earlier reply still holds Finish");
        line = managedLine();
        tunnelHoldDownstreamInput(relay, line);
        tunnelPrevDownstreamPayload(path[kE], line, payload(line, 'z'));
        tunnelHoldUpstreamInput(relay, line);
        setConsumerHold(line, true, true);
        twfRequire(attempt(relay, line) == kTunnelFlowWaiting && tunnelRetryPending(relay, line, true),
                   "a consumer hold did not park the job");
        closeHere(path[kE], line);
        twfRequire(tunnelOutputSealed(relay, line, true) && lineCanStartWork(line, relay) &&
                       ! tunnelConsumerPaused(relay, line, true),
                   "a sealed edge lost its withdrawal or retired the receiver early");
        requireTerminalRetry(relay, line, writer);
        twfRequire(tunnelConsumerPaused(path[kA], line, true), "withdrawal cleared a surviving local hold");
        requireParkedFlow(env);
        tunnelReleaseUpstreamInput(relay, line);
        twfRequire(! tunnelConsumerPaused(path[kA], line, true), "the live side never received its release");
        tunnelReleaseDownstreamInput(relay, line);
        twfRequireEqualText(events.seq, "z", "the admitted reply was lost when its sender closed");
        managedDeath(line);

        twfSetCase("a retry after seal leaves the terminal turn with its pending wake");
        line = managedLine();
        tunnelHoldDownstreamInput(relay, line);
        tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'z'));
        tunnelHoldPressure(path[kD], line, true);
        twfRequire(attempt(relay, line) == kTunnelFlowWaiting, "consumer pressure did not park the job");
        // A timer in the same batch can retry before the wake runs. The
        // earlier reply keeps the owner active while its output is sealed.
        wloopEnterOperation();
        closeHere(path[kD], line);
        twfRequire(tunnelOutputSealed(relay, line, true) && lineCanStartWork(line, relay) &&
                       tunnelRetryPending(relay, line, true) && ! managed.producer_stops && ! managed.writer_stops,
                   "the retry did not fall between sealing and terminal delivery");
        const uint32_t refs = twfLineRefCount(line);
        twfRequire(attempt(relay, line) == kTunnelFlowWaiting && tunnelRetryPending(relay, line, true) &&
                       twfLineRefCount(line) == refs,
                   "a retry took over a pending terminal turn");
        wloopLeaveOperation(env->loop);
        requireTerminalRetry(relay, line, writer);
        tunnelReleaseDownstreamInput(relay, line);
        twfRequireEqualText(events.seq, "z", "a terminal retry lost the earlier reply");
        managedDeath(line);
    }
    relay->onRetryUpstream = observeUpstreamWriter;

    twfSetCase("a one-shot pressure decision can retire its own slot");
    line                        = managedLine();
    relay->onProtocolProgress   = closeOnPressure;
    twfRequire(tunnelNotifyPressure(relay, line, true, false), "pressure watch refused");
    setConsumerHold(line, true, true);
    twfRequire(managed.observations == 1 && managed.cleanups == kCount, "observer reentered or missed cleanup");
    twfRequire(! tunnelNotifyPending(relay, line, true, kNotifyPressure), "the closing observer kept a pending watch");
    relay->onProtocolProgress = NULL;
    managedDeath(line);
}

static void awaitFinalAck(tunnel_t *t, line_t *line)
{
    tunnelDeferFinish(t, line);
    if (tunnelInputHeld(t, line, false))
        tunnelReleaseDownstreamInput(t, line);
}

static void submitFinalAck(tunnel_t *t, line_t *line)
{
    twfRequire(t == path[kE] && ! tunnelRetryPending(t, line, false) &&
                   tunnelProduceDownstream(t, line) == kTunnelFlowProceed,
               "the live side never regained permission");
    ++managed.produced[false];
    tunnelPrevDownstreamPayload(t, line, payload(line, 'g'));
}

static input_result_t receiveFinalAck(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(tunnelFinishIsDeferred(t, line) && consume(line, buf) == 'g', "ACK arrived outside deferred Finish");
    tunnelCompleteFinish(t, line);
    return kInputReady;
}

static void caseDeferredRelease(void)
{
    twfSetCase("a deferred upload Finish may need a final ACK from the still-live download producer");
    tunnel_t *relay             = path[kC];
    relay->fnFinishU            = awaitFinalAck;
    relay->fnPayloadD           = receiveFinalAck;
    path[kE]->onRetryDownstream = submitFinalAck;
    for (unsigned before = 0; before < 2; ++before)
    {
        line_t *line = managedLine();
        tunnelHoldDownstreamInput(relay, line);
        twfRequire(tunnelProduceDownstream(path[kE], line) == kTunnelFlowWaiting,
                   "the pending ACK bypassed the managed input");
        wloopEnterOperation();
        if (before)
        {
            tunnelReleaseInputThen(relay, line, false, rejectStaleRelease);
            twfRequire(tunnelInputReleasing(relay, line, false) && tunnelRetryPending(path[kE], line, false),
                       "the release or the ACK producer was missing before Finish");
        }
        closeHere(path[kA], line);
        twfRequire(tunnelFinishIsDeferred(relay, line), "an empty gate blocked Finish");
        wloopLeaveOperation(getCurrentWorkerLoop());
        twfRequire(! lineIsAlive(line) && ! line->blocked_inputs, "Finish stranded the surviving peer");
        twfRequire(managed.produced[false] == 1 && events.len == 1 && managed.cleanups == kCount,
                   "the last ACK could not complete its release or ran twice");
        managedDeath(line);
    }
    relay->fnFinishU            = tunnelDefaultUpstreamFinish;
    relay->fnPayloadD           = tunnelDefaultDownstreamPayload;
    path[kE]->onRetryDownstream = observeDownstreamProducer;
}

static void releaseDepartedReader(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelNotified(t, line, true, kNotifyReaderGone), "unexpected reader notification");
    twfRequire(! tunnelOutputSealed(t, line, true) && tunnelStreamReaderGone(t, line, true) &&
                   tunnelRetryPending(t, line, true),
               "reader watch lost the still-open relay or its independent writer");
    tunnelCancelUpstreamRetry(t, line);
    tunnelReleaseUpstreamInput(t, line);
}

static void caseManagedReader(void)
{
    twfSetCase("a declared stream relay preserves the reader-loss watch alongside a managed writer");
    path[kE]->fnPayloadU = receiveManagedReply;
    line_t   *line       = managedLine();
    tunnel_t *t          = path[kC];
    static twf_payload_gate_t gate;
    twfParkPayload(&gate, path[kE], line, true);
    tunnelNextUpstreamPayload(path[kD], line, payload(line, 'x'));
    tunnelHoldUpstreamInput(path[kD], line);
    t->onProtocolProgress = releaseDepartedReader;
    twfRequire(tunnelWriteUpstream(t, line) == kTunnelFlowWaiting && tunnelNotifyReaderGone(t, line, true, false),
               "could not arm both the writer and its reader watch");
    tunnelHoldUpstreamInput(t, line);
    tunnelCloseAfterInput(path[kE], line, true);
    twfRequire(! tunnelNotifyPending(t, line, true, kNotifyReaderGone) && ! tunnelRetryPending(t, line, true) &&
                   ! managed.writable[true] && ! managed.writer_stops && ! events.len,
               "the watch did not cancel its obsolete writer while EOF waited");
    tunnelReleaseUpstreamInput(path[kD], line);
    twfRequire(! tunnelConsumerPaused(path[kA], line, true), "reader departure stranded its producer");
    twfReleasePayload(&gate);
    path[kE]->payloadAdmissionU = NULL;
    t->onProtocolProgress       = NULL;
    twfRequireEqualText(events.seq, "x", "departure canceled a previously accepted write");
    managedDeath(line);
    path[kE]->fnPayloadU = receiveGroup;
}

static void beginManagedFinish(tunnel_t *t, line_t *line)
{
    twfRequire(! tunnelRetryPending(t, line, true), "Finish inherited the ordinary writer retry");
    tunnelDeferFinish(t, line);
    twfRequire(tunnelProduceUpstream(t, line) == kTunnelFlowStopped &&
                   tunnelWriteDrain(t, line, true) == kTunnelFlowWaiting,
               "deferred Finish admitted production or lost its drain");
    twfRequire(tunnelProduceUpstream(t, line) == kTunnelFlowStopped &&
                   tunnelWriteUpstream(t, line) == kTunnelFlowStopped && tunnelRetryPending(t, line, true) &&
                   ! line->aborting,
               "an ordinary retry borrowed or displaced the authorized drain");
}

static void completeManagedWriter(tunnel_t *t, line_t *line)
{
    twfRequire(! tunnelRetryPending(t, line, true) && tunnelFinishIsDeferred(t, line) &&
                   tunnelWriteDrain(t, line, true) == kTunnelFlowProceed,
               "an obsolete or obstructed drain entered");
    ++managed.drains;
    tunnelNextUpstreamPayload(t, line, payload(line, 'f'));
    tunnelCompleteFinish(t, line);
}

static void caseManagedFinish(twf_worker_env_t *env)
{
    enum
    {
        kDrainReady,
        kDrainPeerClose,
        kDrainExpiryAtEntry,
        kDrainExpiryWhileParked
    };
    path[kC]->fnFinishU       = beginManagedFinish;
    path[kC]->onRetryUpstream = completeManagedWriter;
    path[kE]->fnPayloadU      = receiveManagedReply;
    for (unsigned mode = kDrainReady; mode <= kDrainExpiryWhileParked; ++mode)
    {
        twfSetCase("the last writer can finish through an empty hold, unless the peer or deadline wins");
        clock_ms     = __real_getHRTimeUs() / 1000U + 1;
        line_t *line = managedLine();
        tunnelHoldUpstreamInput(path[kD], line);
        tunnelHoldUpstreamInput(path[kC], line);
        twfRequire(tunnelWriteUpstream(path[kC], line) == kTunnelFlowWaiting &&
                       tunnelRetryPending(path[kC], line, true),
                   "the writer did not park before Finish");
        closeHere(path[kA], line);
        twfRequire(tunnelFinishIsDeferred(path[kC], line) && tunnelRetryPending(path[kC], line, true),
                   "a held-only gate delayed Finish or dropped the drain wake");
        requireParkedFlow(env);
        if (mode == kDrainPeerClose)
            closeHere(path[kE], line);
        else if (mode == kDrainExpiryWhileParked)
        {
            // D stays blocked. The repeated drain request itself must notice expiry.
            wloopEnterOperation();
            clock_ms = line->close_deadline_ms;
            twfRequire(tunnelWriteDrain(path[kC], line, true) == kTunnelFlowStopped && line->aborting,
                       "an expired drain coalesced with the parked retry");
            wloopLeaveOperation(env->loop);
        }
        else
        {
            wloopEnterOperation();
            tunnelReleaseUpstreamInput(path[kD], line);
            if (mode == kDrainExpiryAtEntry)
                clock_ms = line->close_deadline_ms; // Already ready, but entry is too late.
            wloopLeaveOperation(env->loop);
        }
        const bool expired = mode == kDrainExpiryAtEntry || mode == kDrainExpiryWhileParked;
        twfRequireEqualText(
            events.seq, mode == kDrainReady ? "f" : "", "final output was lost or sent after cancellation");
        twfRequire(managed.drains == (unsigned) (mode == kDrainReady) && line->aborting == expired &&
                       managed.cleanups == kCount,
                   "the bounded drain was repeated, missed expiry or leaked a participant");
        twfRequire(! lineIsAlive(line) && ! line->backlog_count, "a retired source retained work");
        managedDeath(line);
        clock_ms = 0;
        wloopUpdateTime(env->loop);
    }
    path[kC]->fnFinishU       = tunnelDefaultUpstreamFinish;
    path[kC]->onRetryUpstream = observeUpstreamWriter;
    path[kE]->fnPayloadU      = receiveGroup;
}

static void closeManagedCompanion(tunnel_t *t, line_t *line)
{
    twfRequire(line == other_line && lineCanStartWork(outer_line, t), "wrong companion transition");
    tunnelCloseFrom(t, outer_line);
}

static void flushBeforeTransition(tunnel_t *t, line_t *line)
{
    twfRequire(line == outer_line && ! tunnelRetryPending(t, line, true) && ! lineCanStartWork(line, t) &&
                   tunnelWriteDrain(t, line, true) == kTunnelFlowProceed,
               "a queued close permitted new work or blocked the prior handoff");
    ++managed.drains;
    tunnelNextUpstreamPayload(t, line, payload(line, 'a'));
    tunnelReleaseUpstreamInput(t, line);
}

static void rejectRevokedProducer(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    twfRequire(false, "a queued close admitted the revoked downstream producer");
}

static void caseManagedTransition(twf_worker_env_t *env)
{
    twfSetCase("a companion close bars a fresh producer but preserves the writer needed by an earlier delivery");
    tunnel_t *relay          = path[kC];
    relay->fnEstD            = closeManagedCompanion;
    relay->onRetryUpstream   = flushBeforeTransition;
    relay->onRetryDownstream = rejectRevokedProducer;
    path[kE]->fnPayloadU     = receiveManagedReply;
    outer_line               = managedLine();
    other_line               = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], other_line);
    tunnelHoldUpstreamInput(path[kD], outer_line);
    // The same private suffix first blocked during normal operation. It
    // now has to drain before a pending close. Preserve one wake even if
    // a final ordinary retry arrives before the transition.
    twfRequire(tunnelWriteUpstream(relay, outer_line) == kTunnelFlowWaiting &&
                   tunnelWriteDrain(relay, outer_line, true) == kTunnelFlowWaiting &&
                   tunnelWriteUpstream(relay, outer_line) == kTunnelFlowWaiting && twfLineRefCount(outer_line) == 2,
               "authorizing an existing writer for drain lost or duplicated its registration");
    tunnelHoldUpstreamInput(relay, outer_line);
    tunnelNextUpstreamPayload(path[kB], outer_line, payload(outer_line, 'b'));
    wloopEnterOperation();
    twfRequire(tunnelYieldDownstreamProducer(relay, outer_line) == kTunnelFlowWaiting &&
                   tunnelRetryPending(relay, outer_line, false) && tunnelRetryPending(relay, outer_line, true),
               "the downstream producer and upstream drain did not coexist");
    tunnelPrevDownstreamEst(path[kD], other_line);
    wloopLeaveOperation(env->loop);
    twfRequire(! lineCanStartWork(outer_line, relay) && tunnelRetryPending(relay, outer_line, true) &&
                   ! tunnelRetryPending(relay, outer_line, false) && ! events.len,
               "pending close missed a revocation or lost the required writer");
    requireParkedFlow(env);
    tunnelReleaseUpstreamInput(path[kD], outer_line);
    twfRequireEqualText(events.seq, "ab", "transition overtook or discarded the earlier handoff");
    twfRequire(managed.drains == 1 && managed.cleanups == kCount, "queued transition missed a drain or cleanup");
    managedDeath(outer_line);
    closeHere(path[kA], other_line);
    managedDeath(other_line);
    other_line = outer_line  = NULL;
    relay->fnEstD            = tunnelDefaultDownstreamEst;
    relay->onRetryUpstream   = observeUpstreamWriter;
    relay->onRetryDownstream = NULL;
    path[kE]->fnPayloadU     = receiveGroup;
}

static void queueManagedTurn(void *context)
{
    line_t *line = context;
    // B can settle its empty input while C's hold still parks its writer.
    tunnelHoldUpstreamInput(path[kB], line);
    tunnelReleaseInputThen(path[kB], line, true, rejectStaleRelease);
    twfRequire(tunnelYieldDownstreamProducer(path[kE], line) == kTunnelFlowWaiting,
               "could not queue a ready producer at shutdown");
}

static void caseManagedStop(twf_worker_env_t *env)
{
    twfSetCase("quiescence revokes a ready release and three retries, then drain still finds a held-only gate");
    line_t *line = managedLine();
    tunnelHoldUpstreamInput(path[kC], line);
    twfRequire(tunnelWriteUpstream(path[kB], line) == kTunnelFlowWaiting &&
                   tunnelProduceUpstream(path[kA], line) == kTunnelFlowWaiting && ! line->backlog_count &&
                   line->blocked_inputs == 1,
               "the empty gate did not own a writer and producer");
    requireParkedFlow(env);
    wloopInvokeControlCallback(env->loop, queueManagedTurn, line);
    twfRequire(tunnelRetryPending(path[kA], line, true) && tunnelRetryPending(path[kB], line, true) &&
                   tunnelRetryPending(path[kE], line, false) && tunnelInputReleasing(path[kB], line, true) &&
                   twfLineRefCount(line) == 2 && line->blocked_inputs == 1 && tunnelInputHeld(path[kC], line, true),
               "the release and three retries changed line ownership or the held input");
    wloopBeginQuiesce(env->loop);
    tunnelDispatchQuiesce(&env->worker);
    twfRequire(! managed.produced[true] && ! managed.produced[false] && ! managed.writable[true] &&
                   ! tunnelRetryPending(path[kA], line, true) && ! tunnelRetryPending(path[kB], line, true) &&
                   ! tunnelRetryPending(path[kE], line, false) && ! tunnelInputReleasing(path[kB], line, true) &&
                   twfLineRefCount(line) == 2 && line->blocked_inputs == 1 && tunnelInputHeld(path[kC], line, true),
               "quiescence entered or retained a managed wake or lost the held input before drain");
    tunnelDispatchDrain(&env->worker);
    twfRequireEqualText(abort_order.seq, "BCDEA", "a held-only gate vanished from worker drain");
    managedDeath(line);
}
