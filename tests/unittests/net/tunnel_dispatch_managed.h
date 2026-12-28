#pragma once

/*
 * Part of waterwall.tunnel_dispatch_unit. The creator A and borrower E
 * produce in opposite directions on one pooled normal line. B and D
 * relay pressure and can write toward C. C holds input and can own one
 * accepted write. Each slot has one retry per data direction.
 * Use the driver's real worker, grant ledger, controlled clock and teardown.
 */
#include "fixtures/payload_gate.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

typedef enum
{
    kManagedIdle,
    kManagedGenerate,
    kManagedWrite
} managed_phase_t;

typedef struct
{
    dispatch_state_t state;
    managed_phase_t  phase;
    sbuf_t          *suffix;
} managed_slot_t;

static struct
{
    unsigned produced[2], writable[2], producer_stops, writer_stops, remaining;
    unsigned drains, observations, cleanups;
} managed;

static void managedCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    for (unsigned up = 0; up < 2; ++up)
        twfRequire(! tunnelRetryPending(t, line, up) && ! tunnelInputReleasing(t, line, up) &&
                       ! tunnelInputGated(t, line, up),
                   "a retry, release or gate survived slot retirement");
    managed_slot_t *slot = lineGetState(line, t);
    if (slot->suffix)
    {
        twfRequire(reason == kLineCleanupAbort, "lost an accepted write on orderly close");
        lineReuseBuffer(line, slot->suffix);
    }
    ++managed.cleanups;
    cleanup(t, line, reason);
}

static line_t *managedLine(void)
{
    memoryZero(&managed, sizeof(managed));
    events = abort_order = (twf_trace_t) {0};
    line_t *line         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    return line;
}

static void managedDeath(line_t *line)
{
    twfRequire(! line->blocked_inputs && ! line->dispatch_queue && ! line->default_budget.used.charge &&
                   ! line->default_budget.used.bytes && ! line->close_item &&
                   (! line->progress_slots.next || list_empty(&line->progress_slots)) && ! line->progress_ready,
               "a managed gate, charge, deadline or progress request survived cleanup");
    checkDeath(line);
}

static void observeProducer(tunnel_t *t, line_t *line, bool up)
{
    checkProtectedState(t, line);
    twfRequire(! tunnelRetryPending(t, line, up), "producer entered with a stale registration");
    const tunnel_progress_t progress = tunnelProduce(t, line, up);
    if (progress == kTunnelFlowStopped)
    {
        twfRequire(tunnelOutputSealed(t, line, up), "producer stopped on an open path");
        ++managed.producer_stops;
        return;
    }
    twfRequire(progress == kTunnelFlowProceed && ! tunnelConsumerPaused(t, line, up) &&
                   ! tunnelProducerShouldYield(line, up),
               "producer callback ran before permission or kept its own registration");
    ++managed.produced[up];
    if (up && managed.remaining)
    {
        --managed.remaining;
        tunnelNextUpstreamPayload(t, line, payload(line, 'x'));
        if (managed.remaining)
            twfRequire(tunnelYieldUpstreamProducer(t, line) == kTunnelFlowWaiting, "generator lost its next turn");
    }
}

static void observeWriter(tunnel_t *t, line_t *line, bool up)
{
    checkProtectedState(t, line);
    twfRequire(! tunnelRetryPending(t, line, up), "writer entered with a stale registration");
    const tunnel_progress_t progress = tunnelWrite(t, line, up);
    if (progress == kTunnelFlowStopped)
    {
        twfRequire(tunnelOutputSealed(t, line, up), "writer stopped on an open path");
        ++managed.writer_stops;
        return;
    }
    twfRequire(progress == kTunnelFlowProceed && ! tunnelConsumerPaused(t, line, up) &&
                   ! tunnelNeighborPayloadBlocked(t, line, up),
               "writer woke without a ready first handoff");
    ++managed.writable[up];
}

static void observeUpstreamProducer(tunnel_t *t, line_t *line)
{
    observeProducer(t, line, true);
}

static void observeDownstreamProducer(tunnel_t *t, line_t *line)
{
    observeProducer(t, line, false);
}

static void observeUpstreamWriter(tunnel_t *t, line_t *line)
{
    observeWriter(t, line, true);
}

static void observeDownstreamWriter(tunnel_t *t, line_t *line)
{
    observeWriter(t, line, false);
}

static void setConsumerHold(line_t *line, bool up, bool paused)
{
    tunnel_t *receiver = path[up ? kE : kA];
    if (paused)
        tunnelHoldPressure(receiver, line, up);
    else
        tunnelReleaseInput(receiver, line, up);
}

static void requireParkedFlow(twf_worker_env_t *env)
{
    twfRequire(! twfWorkerRunnableCount(env) && ! wloopDeferPending(&env->worker.dispatch.wake),
               "waiting for a gate or a consumer hold caused polling");
}

/* B has one generator and D has one writer. Both use only a retry. */
static void generateOneUpload(tunnel_t *t, line_t *line)
{
    const tunnel_progress_t progress = tunnelProduceUpstream(t, line);
    if (progress == kTunnelFlowWaiting)
        return;
    twfRequire(progress == kTunnelFlowProceed && ! managed.produced[true], "lost or repeated the generated byte");
    ++managed.produced[true];
    tunnelNextUpstreamPayload(t, line, payload(line, 'g'));
}

static void writeOneUpload(tunnel_t *t, line_t *line)
{
    managed_slot_t *slot = lineGetState(line, t);
    twfRequire(slot->suffix != NULL, "writer ran without an accepted byte");
    const tunnel_progress_t progress = tunnelWriteUpstream(t, line);
    if (progress == kTunnelFlowWaiting)
        return;
    twfRequire(progress == kTunnelFlowProceed, "the live writer lost its output");
    ++managed.writable[true];
    sbuf_t *buf  = slot->suffix;
    slot->suffix = NULL;
    tunnelNextUpstreamPayload(t, line, buf);
}

static input_result_t acceptOneUpload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t         *buf  = inputTake(input);
    managed_slot_t *slot = lineGetState(line, t);
    twfRequire(! slot->suffix, "a second upload replaced the pending byte");
    slot->suffix = buf;
    writeOneUpload(t, line);
    return kInputReady;
}

static input_result_t receiveManagedReply(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    checkProtectedState(t, line);
    discard consume(line, buf);
    return kInputReady;
}

static void caseSingleManagedJobs(twf_worker_env_t *env)
{
    twfSetCase("a voluntary producer yield and a silent writer wake need no pressure handler");
    tunnel_t *generator        = path[kB];
    tunnel_t *writer           = path[kD];
    generator->onRetryUpstream = generateOneUpload;
    writer->onRetryUpstream    = writeOneUpload;
    writer->fnPayloadU         = acceptOneUpload;
    path[kE]->fnPayloadU       = receiveManagedReply;
    line_t *line               = managedLine();
    setConsumerHold(line, true, true);
    twfRequire(tunnelConsumerPaused(path[kA], line, true) && ! line->backlog_count,
               "an idle hold was queued or failed to reach the source");
    setConsumerHold(line, true, false);
    twfRequire(! tunnelConsumerPaused(path[kA], line, true), "an idle path retained a released hold");
    twfRequire(! managed.produced[true] && ! managed.writable[true] && ! events.len && ! line->backlog_count,
               "release started an idle job");

    static twf_payload_gate_t first;
    twfParkPayload(&first, path[kE], line, true);
    tunnelNextUpstreamPayload(writer, line, payload(line, 'a'));
    twfRequire(tunnelYieldUpstreamProducer(generator, line) == kTunnelFlowWaiting && managed.produced[true] == 1 &&
                   ! managed.writable[true] && ! events.len && line->backlog_count == 1 && twfLineRefCount(line) == 3,
               "the empty-queue yield or the writer's private handoff was lost");
    requireParkedFlow(env);
    twfReleasePayload(&first);
    path[kE]->payloadAdmissionU = NULL;
    twfRequireEqualText(events.seq, "ag", "the silent gate lost or repeated the accepted upload");
    twfRequire(! tunnelConsumerPaused(path[kA], line, true), "a yield or a silent gate caused pressure");
    twfRequire(managed.produced[true] == 1 && managed.writable[true] == 1 && twfLineRefCount(line) == 2,
               "the writer consumed a second turn or left one pending");
    closeHere(path[kA], line);
    managedDeath(line);
    generator->onRetryUpstream = observeUpstreamWriter;
    writer->onRetryUpstream    = observeUpstreamWriter;
    writer->fnPayloadU         = tunnelDefaultUpstreamPayload;
    path[kE]->fnPayloadU       = receiveGroup;
}

static void caseCombinedHolds(twf_worker_env_t *env)
{
    tunnel_t *relay             = path[kC];
    path[kD]->onRetryDownstream = observeDownstreamWriter;
    for (unsigned up = 0; up < 2; ++up)
        for (unsigned local_first = 0; local_first < 2; ++local_first)
        {
            twfSetCase("overlapping holds wake the producer and writer once after the last release");
            line_t   *line           = managedLine();
            tunnel_t *source         = path[up ? kA : kE];
            tunnel_t *writer         = path[up ? kB : kD];
            tunnel_t *reverse        = path[up ? kE : kA];
            tunnel_t *reverse_writer = path[up ? kD : kB];
            if (! local_first)
                setConsumerHold(line, up, true);
            tunnelHoldInput(relay, line, up);
            tunnelHoldInput(relay, line, up);
            if (local_first)
                setConsumerHold(line, up, true);
            twfRequire(tunnelInputHeld(relay, line, up) && tunnelInputGated(relay, line, up) &&
                           ! tunnelInputGated(relay, line, ! up) && line->blocked_inputs == 1 &&
                           tunnelConsumerPaused(relay, line, up) && tunnelConsumerPaused(writer, line, up) &&
                           tunnelConsumerPaused(source, line, up) && ! tunnelConsumerPaused(reverse, line, ! up),
                       "local and received pressure lost direction or double-counted the gate");
            twfRequire(tunnelProduce(reverse, line, ! up) == kTunnelFlowProceed &&
                           tunnelWrite(reverse_writer, line, ! up) == kTunnelFlowProceed && twfLineRefCount(line) == 2,
                       "a ready reverse operation stalled or subscribed for another turn");
            for (unsigned i = 0; i < 2; ++i)
                twfRequire(tunnelProduce(source, line, up) == kTunnelFlowWaiting &&
                               tunnelWrite(writer, line, up) == kTunnelFlowWaiting && twfLineRefCount(line) == 2,
                           "a producer or writer missed the delivered hold");

            if (local_first)
                tunnelReleaseInput(relay, line, up);
            else
                setConsumerHold(line, up, false);
            twfRequire(tunnelInputHeld(relay, line, up) == ! local_first &&
                           tunnelConsumerPaused(relay, line, up) == local_first &&
                           tunnelRetryPending(source, line, up) && tunnelRetryPending(writer, line, up) &&
                           ! managed.produced[up] && ! managed.writable[up],
                       "the first release cleared an independent reason");
            twfRequire(tunnelConsumerPaused(source, line, up), "an overlapping hold failed to keep the source stopped");
            requireParkedFlow(env);
            if (local_first)
                setConsumerHold(line, up, false);
            else
                tunnelReleaseInput(relay, line, up);
            tunnelReleaseInput(relay, line, up);
            twfRequire(! tunnelConsumerPaused(source, line, up), "source release was missing or duplicated");
            twfRequire(! tunnelConsumerPaused(reverse, line, ! up) && managed.produced[up] == 1 &&
                           managed.writable[up] == 1 && ! managed.produced[! up] && ! managed.writable[! up] &&
                           ! line->blocked_inputs && ! managed.producer_stops && ! managed.writer_stops &&
                           twfLineRefCount(line) == 2,
                       "wakes coalesced with one another, repeated, crossed directions or retained the line");
            closeHere(path[kA], line);
            twfRequire(managed.cleanups == kCount, "an attached protocol missed cleanup");
            managedDeath(line);
        }
    path[kD]->onRetryDownstream = NULL;
}

/* Notification flags are cleared before entry, independently of other
 * readiness requirements for the same writer. */
static void recordManagedProgress(tunnel_t *owner, line_t *line)
{
    checkProtectedState(owner, line);
    ++managed.observations;
    twfRequire(! tunnelNotified(owner, line, true, kNotifyTurn), "a canceled turn survived coalescing");
    if (tunnelNotified(owner, line, true, kNotifyPressure))
        twfRecord(&events, 'l');
    if (tunnelNotified(owner, line, false, kNotifyPressure))
        twfRecord(&events, 'd');
    if (tunnelNotified(owner, line, true, kNotifyGateOpen))
        twfRecord(&events, 'g');
    if (tunnelNotified(owner, line, true, kNotifyWritable))
        twfRecord(&events, 'w');
}

static void casePressureDecisions(twf_worker_env_t *env)
{
    twfSetCase("pressure is current state and a scoped notification sees only the latest level");
    tunnel_t *owner           = path[kC];
    owner->onProtocolProgress = recordManagedProgress;
    line_t *line              = managedLine();
    twfRequire(tunnelNotifyPressure(owner, line, true, false), "pressure notification refused");
    wloopEnterOperation();
    setConsumerHold(line, true, true);
    twfRequire(tunnelConsumerPaused(owner, line, true) && ! events.len && ! line->backlog_count,
               "pressure callback reentered its caller");
    setConsumerHold(line, true, false);
    twfRequire(! tunnelConsumerPaused(owner, line, true), "release waited for a later callback");
    wloopLeaveOperation(env->loop);
    twfRequire(! events.len && tunnelNotifyPending(owner, line, true, kNotifyPressure) && twfLineRefCount(line) == 2,
               "a transient hold woke the protocol or dropped its decision");
    requireParkedFlow(env);

    setConsumerHold(line, false, true);
    twfRequire(! events.len && tunnelNotifyPending(owner, line, true, kNotifyPressure),
               "opposite pressure woke the upload decision");
    setConsumerHold(line, true, true);
    twfRequireEqualText(events.seq, "l", "the first lasting change missed its one-shot decision");
    twfRequire(! tunnelNotifyPending(owner, line, true, kNotifyPressure) && twfLineRefCount(line) == 2,
               "one-shot decision retained its owner");
    tunnelHoldUpstreamInput(path[kD], line);
    twfRequire(tunnelNotifyWritable(owner, line, true, false) && tunnelNotifyGateOpen(owner, line, true, false),
               "could not wait independently for control and ordinary output");
    requireParkedFlow(env);
    tunnelReleaseUpstreamInput(path[kD], line);
    twfRequireEqualText(events.seq, "lg", "an advisory hold blocked control output or admitted an ordinary write");
    twfRequire(tunnelNotifyPending(owner, line, true, kNotifyWritable) &&
                   ! tunnelNotifyPending(owner, line, true, kNotifyGateOpen),
               "opening the gate consumed the wrong wait");
    setConsumerHold(line, true, false);
    twfRequireEqualText(events.seq, "lgw", "a one-shot watch ran again or the ordinary writer never woke");
    setConsumerHold(line, false, false);

    // A carrier can sample and act on the blocked level before the
    // original decision runs. It now needs to see the next release.
    wloopEnterOperation();
    twfRequire(tunnelNotifyPressure(owner, line, true, false), "carrier did not arm a consumer check");
    setConsumerHold(line, true, true);
    twfRequire(tunnelPressureChanged(owner, line, true), "a new consumer hold was invisible before decision entry");
    twfRequire(tunnelNotifyPressure(owner, line, true, false) && ! tunnelPressureChanged(owner, line, true) &&
                   twfLineRefCount(line) == 2,
               "resampling a queued decision duplicated its line reference");
    setConsumerHold(line, true, false);
    wloopLeaveOperation(env->loop);
    twfRequireEqualText(events.seq, "lgwl", "carrier missed the release after observing a short hold");
    twfRequire(! tunnelNotifyPending(owner, line, true, kNotifyPressure) && twfLineRefCount(line) == 2,
               "resampled decision survived its wake");

    // Keep C alive behind admitted input while it loses the output.
    // Its consumer was already clear, so a change of level alone cannot wake it.
    tunnelHoldDownstreamInput(owner, line);
    tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'z'));
    twfRequire(tunnelNotifyPressure(owner, line, true, false), "could not rearm the pressure decision");
    closeHere(path[kD], line);
    twfRequire(tunnelOutputSealed(owner, line, true) && ! tunnelNotifyPending(owner, line, true, kNotifyPressure) &&
                   lineCanStartWork(line, owner),
               "a sealed edge stranded the pressure decision");
    twfRequireEqualText(events.seq, "lgwll", "output loss missed or repeated the final wake");
    tunnelReleaseDownstreamInput(owner, line);
    twfRequireEqualText(events.seq, "lgwllz", "the final wake discarded an earlier reply");
    managedDeath(line);

    twfSetCase("both directions and duplicate readiness requests share a single protected turn");
    line = managedLine();
    wloopEnterOperation();
    twfRequire(tunnelNotifyPressure(owner, line, true, false) && tunnelNotifyPressure(owner, line, false, false) &&
                   tunnelNotifyGateOpen(owner, line, true, false) && tunnelNotifyGateOpen(owner, line, true, false) &&
                   tunnelRequestTurn(owner, line, true, false),
               "the protocol could not request independent progress in both directions");
    setConsumerHold(line, true, true);
    setConsumerHold(line, false, true);
    tunnelCancelNotify(owner, line, true, kNotifyTurn);
    twfRequire(! managed.observations && twfLineRefCount(line) == 2, "arming progress ran or retained the protocol");
    wloopLeaveOperation(env->loop);
    twfRequireEqualText(events.seq, "ldg", "coalescing lost a direction or repeated a readiness flag");
    twfRequire(managed.observations == 1 &&
                   ! tunnelNotifyPending(owner, line, true, kNotifyGateOpen | kNotifyPressure) &&
                   ! tunnelNotifyPending(owner, line, false, kNotifyPressure),
               "one callback did not consume both sets of ready flags");
    closeHere(path[kA], line);
    managedDeath(line);
    owner->onProtocolProgress = NULL;
}

static void caseRequiredControlInput(void)
{
    for (unsigned up = 0; up < 2; ++up)
    {
        twfSetCase("required control input masks inherited pressure only in its own direction");
        line_t   *line    = managedLine();
        tunnel_t *source  = path[up ? kA : kE];
        tunnel_t *decoder = path[kC];
        setConsumerHold(line, up, true);
        setConsumerHold(line, ! up, true);
        tunnelRequireControlInput(decoder, line, up, true);
        twfRequire(tunnelConsumerPaused(decoder, line, up) && ! tunnelConsumerPaused(source, line, up) &&
                       tunnelConsumerPaused(path[up ? kE : kA], line, ! up) &&
                       tunnelProduce(source, line, up) == kTunnelFlowProceed,
                   "the decoder forgot its consumer, blocked control input or changed the other direction");
        tunnelHoldInput(decoder, line, up);
        twfRequire(tunnelConsumerPaused(source, line, up) && tunnelInputHeld(decoder, line, up),
                   "a control obligation bypassed a local hold");
        tunnelReleaseInput(decoder, line, up);
        twfRequire(! tunnelConsumerPaused(source, line, up) && tunnelConsumerPaused(decoder, line, up),
                   "local release failed to preserve the control obligation");
        tunnelRequireControlInput(decoder, line, up, false);
        twfRequire(tunnelConsumerPaused(source, line, up) && ! line->backlog_count,
                   "consumer pressure was not restored immediately");
        tunnelRequireControlInput(decoder, line, up, true);
        tunnelMakeTransparent(decoder, line);
        twfRequire(tunnelConsumerPaused(source, line, up) && tunnelIsTransparentForLine(decoder, line),
                   "transparency retained an obsolete control obligation");
        setConsumerHold(line, up, false);
        setConsumerHold(line, ! up, false);
        twfRequire(! tunnelConsumerPaused(source, line, up) && ! line->blocked_inputs && twfLineRefCount(line) == 2,
                   "release through a transparent hop retained pressure or work");
        closeHere(path[kA], line);
        managedDeath(line);
    }
}

static void emptyManagedRelease(tunnel_t *t, line_t *line)
{
    checkProtectedState(t, line);
    twfRequire(! tunnelInputReleasing(t, line, true), "release callback inherited the pending release");
    twfRecord(&events, '!');
}

static void caseEmptyManagedGate(twf_worker_env_t *env)
{
    twfSetCase("a silent admission rule parks the next delivery after an empty input release");
    line_t                   *line = managedLine();
    tunnel_t                 *t    = path[kC];
    static twf_payload_gate_t gate;
    twfParkPayload(&gate, t, line, true);
    path[kE]->fnPayloadU = receiveManagedReply;
    tunnelHoldUpstreamInput(t, line);
    tunnelHoldUpstreamInput(t, line);
    twfRequire(line->blocked_inputs == 1, "an idempotent hold counted the same input twice");
    tunnelReleaseInputThen(t, line, true, emptyManagedRelease);
    twfRequire(! tunnelInputGated(t, line, true) && ! tunnelConsumerPaused(path[kA], line, true),
               "an empty release retained its hold");
    twfRequireEqualText(events.seq, "!", "empty release lost its completion");
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'x'));
    twfRequire(tunnelInputGated(t, line, true) && ! tunnelInputHeld(t, line, true) &&
                   ! tunnelConsumerPaused(path[kA], line, true) && tunnelReceiverPayloadPending(t, line, true),
               "an empty release bypassed capacity admission or applied producer pressure");
    requireParkedFlow(env);
    twfReleasePayload(&gate);
    twfRequireEqualText(events.seq, "!x", "the capacity wake lost its original delivery");
    closeHere(path[kA], line);
    managedDeath(line);
    t->payloadAdmissionU = NULL;
    path[kE]->fnPayloadU = receiveGroup;
}

static input_result_t renewAdvisoryHold(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (consume(line, buf) == 'a')
        tunnelHoldPressure(t, line, true);
    else
        tunnelReleaseUpstreamInput(t, line);
    return kInputReady;
}

static void rejectStaleRelease(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    twfRequire(false, "a renewed hold ran the previous release completion");
}

static void caseAdvisoryHold(twf_worker_env_t *env)
{
    twfSetCase("a small lookup renews pressure during replay but leaves input open for its next byte");
    tunnel_t *owner   = path[kC];
    owner->fnPayloadU = renewAdvisoryHold;
    line_t *line      = managedLine();
    tunnelHoldUpstreamInput(owner, line);
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'a'));
    tunnelReleaseInputThen(owner, line, true, rejectStaleRelease);
    twfRequire(! tunnelInputHeld(owner, line, true) && ! tunnelInputGated(owner, line, true) &&
                   ! line->blocked_inputs && tunnelConsumerPaused(path[kA], line, true) && events.len == 1,
               "pressure-only renewal blocked required input or released its producer");
    requireParkedFlow(env);
    tunnelHoldUpstreamInput(owner, line);
    tunnelHoldPressure(owner, line, true);
    twfRequire(! tunnelInputGated(owner, line, true) && ! line->blocked_inputs,
               "a pressure-only hold left its old managed gate closed");
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'b'));
    twfRequireEqualText(events.seq, "ab", "pressure-only renewal stranded admitted input");
    twfRequire(! tunnelConsumerPaused(path[kA], line, true), "pressure-only renewal broke the original cycle");
    closeHere(path[kA], line);
    managedDeath(line);
    owner->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void caseManagedRecheck(twf_worker_env_t *env)
{
    twfSetCase("an independent retry cannot steal a ready continuation, and a silent reblock parks it again");
    path[kD]->onRetryDownstream = observeDownstreamWriter;
    for (unsigned up = 0; up < 2; ++up)
    {
        line_t   *line   = managedLine();
        tunnel_t *source = path[up ? kA : kE];
        tunnel_t *writer = path[up ? kB : kD];
        tunnel_t *first  = path[kC];
        static twf_payload_gate_t gate[2];
        setConsumerHold(line, up, true);
        twfRequire(tunnelProduce(source, line, up) == kTunnelFlowWaiting &&
                       tunnelWrite(writer, line, up) == kTunnelFlowWaiting,
                   "missing producer and writer turns");
        wloopEnterOperation();
        setConsumerHold(line, up, false);
        twfRequire(tunnelProduce(source, line, up) == kTunnelFlowWaiting &&
                       tunnelWrite(writer, line, up) == kTunnelFlowWaiting && twfLineRefCount(line) == 2,
                   "independent attempt consumed or duplicated an already scheduled turn");
        twfParkPayload(&gate[up], first, line, up);
        twfRequire(tunnelSubmitPayload(writer, line, up, payload(line, 'x'), NULL, NULL) == kTunnelPayloadQueued,
                   "the replacement handoff did not park at its destination");
        wloopLeaveOperation(env->loop);
        twfRequire(managed.produced[up] == 1 && ! managed.writable[up] && ! tunnelRetryPending(source, line, up) &&
                       tunnelRetryPending(writer, line, up) && twfLineRefCount(line) == 3,
                   "producer and writer did not recheck their own constraints");
        requireParkedFlow(env);
        twfReleasePayload(&gate[up]);
        if (up)
            first->payloadAdmissionU = NULL;
        else
            first->payloadAdmissionD = NULL;
        twfRequire(managed.writable[up] == 1 && ! tunnelRetryPending(writer, line, up) && twfLineRefCount(line) == 2,
                   "silent reopening did not wake the writer");
        twfRequire(! tunnelConsumerPaused(source, line, up), "the silent reblock generated pressure");
        for (unsigned ready = 0; ready < 2; ++ready)
            for (unsigned cancel_writer = 0; cancel_writer < 2; ++cancel_writer)
            {
                const unsigned produced = managed.produced[up], written = managed.writable[up];
                setConsumerHold(line, up, true);
                twfRequire(tunnelProduce(source, line, up) == kTunnelFlowWaiting &&
                               tunnelWrite(writer, line, up) == kTunnelFlowWaiting,
                           "could not arm before cancellation");
                wloopEnterOperation();
                if (ready)
                    setConsumerHold(line, up, false);
                for (unsigned i = 0; i < 2; ++i)
                    tunnelCancelRetry(cancel_writer ? writer : source, line, up);
                twfRequire(twfLineRefCount(line) == 2 && tunnelRetryPending(writer, line, up) == ! cancel_writer &&
                               tunnelRetryPending(source, line, up) == cancel_writer,
                           "cancellation removed the wrong owner's retry");
                if (! ready)
                    setConsumerHold(line, up, false);
                wloopLeaveOperation(env->loop);
                twfRequire(managed.produced[up] == produced + cancel_writer &&
                               managed.writable[up] == written + ! cancel_writer && twfLineRefCount(line) == 2,
                           "cancellation lost the other job or allowed a stale callback");
            }
        twfRequire(! tunnelConsumerPaused(source, line, up), "canceling a retry changed pressure delivery");
        closeHere(path[kA], line);
        managedDeath(line);
    }
    path[kD]->onRetryDownstream = NULL;
}

/* B finishes an admitted three-piece batch. The first handoff parks at C
 * behind E's closed gate. C must drain its own suffix before B's next piece
 * can enter, even if the worker has spent its event allowance elsewhere. */
static input_result_t managedBatch(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelNextUpstreamPayload(t, line, buf);
    twfRequire(tunnelConsumerPaused(t, line, true) && tunnelConsumerPaused(path[kA], line, true) &&
                   ! line->backlog_count && ! managed.produced[true],
               "a nested hold must be immediately visible without queuing a reverse event");
    tunnelNextUpstreamPayload(t, line, payload(line, 'b'));
    tunnelNextUpstreamPayload(t, line, payload(line, 'c'));
    return kInputReady;
}

static void drainManagedInput(tunnel_t *t, line_t *line)
{
    managed_slot_t *slot = lineGetState(line, t);
    twfRequire(slot->suffix && tunnelInputHeld(t, line, true) && ! tunnelRetryPending(t, line, true) &&
                   tunnelWriteUpstream(t, line) == kTunnelFlowProceed,
               "pending writer lost its item, obeyed its own input hold or ran twice");
    ++managed.drains;
    sbuf_t *buf  = slot->suffix;
    slot->suffix = NULL;
    tunnelNextUpstreamPayload(t, line, buf);
    tunnelReleaseUpstreamInput(t, line);
}

static input_result_t takeManagedInput(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t         *buf  = inputTake(input);
    managed_slot_t *slot = lineGetState(line, t);
    twfRequire(! slot->suffix && ! tunnelInputHeld(t, line, true), "later delivery overtook accepted work");
    slot->suffix = buf;
    twfRequire(tunnelWriteUpstream(t, line) == kTunnelFlowWaiting, "writer skipped the downstream hold");
    tunnelHoldUpstreamInput(t, line);
    return kInputReady;
}

static input_result_t consumeManagedInput(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (sbufReadUI8(buf) == '!')
    {
        lineReuseBuffer(line, buf);
        for (unsigned i = 0; i <= kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(t, line);
        return kInputReady;
    }
    if (consume(line, buf) == 'c')
        tunnelHoldPressure(t, line, true); // The last write leaves the consumer held.
    else
        tunnelHoldUpstreamInput(t, line);
    return kInputReady;
}

static void caseManagedReplay(twf_worker_env_t *env)
{
    path[kB]->fnPayloadU      = managedBatch;
    path[kC]->fnPayloadU      = takeManagedInput;
    path[kC]->onRetryUpstream = drainManagedInput;
    path[kE]->fnPayloadU      = consumeManagedInput;
    for (unsigned yield = 0; yield < 2; ++yield)
    {
        twfSetCase("a private writer drains through its own hold and replay renews the same source hold");
        line_t *line = managedLine();
        makeTransparent(path[kD], line);
        tunnelHoldUpstreamInput(path[kE], line);
        tunnelNextUpstreamPayload(path[kA], line, payload(line, 'a'));
        twfRequire(lineQueuedPayloadCount(line, true) == 2 && line->blocked_inputs == 2 &&
                       tunnelRetryPending(path[kC], line, true) &&
                       tunnelProduceUpstream(path[kA], line) == kTunnelFlowWaiting,
                   "the decoder could not finish its batch into WW's closed input");
        tunnelPrevDownstreamPayload(path[kE], line, payload(line, 'z'));
        twfRequireEqualText(events.seq, "z", "the upload blocked a reply");

        line_t *other = NULL;
        if (yield)
        {
            other = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], other);
            // Fill the other line with earlier control records. Each Est
            // reverses direction and stays queued until its sender returns.
            tunnelNextUpstreamPayload(path[kD], other, payload(other, '!'));
            twfRequire(wloopDeferPending(&env->worker.dispatch.wake), "companion did not exhaust the event quantum");
        }
        tunnelReleaseUpstreamInput(path[kE], line);
        twfRequireEqualText(events.seq, "za", "a writer stalled behind its own receiver");
        if (yield)
        {
            twfRequire(lineRunnableEventCount(line) == 2, "replay borrowed the next event quantum");
            tunnelHoldUpstreamInput(path[kC], line);
            twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && ! lineRunnableEventCount(line) &&
                           lineQueuedPayloadCount(line, true) == 2 && ! lineRunnableEventCount(other),
                       "a second hold before replay lost FIFO work or blocked the other line");
            tunnelReleaseUpstreamInput(path[kC], line);
        }
        twfRequire(lineQueuedPayloadCount(line, true) == 1 && tunnelRetryPending(path[kC], line, true),
                   "replay failed to retain the second piece");
        tunnelReleaseUpstreamInput(path[kE], line);
        twfRequire(! tunnelPayloadPending(line, true) && tunnelRetryPending(path[kC], line, true),
                   "the last replay failed to reacquire the hold");
        tunnelReleaseUpstreamInput(path[kE], line);
        twfRequireEqualText(events.seq, "zabc", "writer cursor or FIFO changed");
        twfRequire(managed.drains == 3 && ! managed.produced[true] && ! line->blocked_inputs &&
                       tunnelConsumerPaused(path[kC], line, true) && ! tunnelRetryPending(path[kC], line, true) &&
                       tunnelRetryPending(path[kA], line, true),
                   "final handoff missed the consumer hold");
        twfRequire(tunnelConsumerPaused(path[kA], line, true), "the last handoff lost the source hold");
        requireParkedFlow(env);
        tunnelReleaseUpstreamInput(path[kE], line);
        twfRequire(! tunnelConsumerPaused(path[kA], line, true), "the final release lost the original obligation");
        twfRequire(managed.produced[true] == 1 && twfLineRefCount(line) == 2,
                   "replay required an extra input or left a wake behind");
        closeHere(path[kA], line);
        managedDeath(line);
        if (other)
        {
            closeHere(path[kA], other);
            managedDeath(other);
        }
    }
    path[kB]->fnPayloadU      = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadU      = tunnelDefaultUpstreamPayload;
    path[kC]->onRetryUpstream = observeUpstreamWriter;
    path[kE]->fnPayloadU      = receiveGroup;
}

static void caseManagedPacing(twf_worker_env_t *env)
{
    static twf_payload_gate_t gate[kCount];
    const size_t high = kLinePayloadLimit / 2, middle = 3000U << 10, low = kLinePayloadLimit / 4;
    tunnel_t    *source = path[kA];
    tunnel_t    *writer = path[kD];
    for (unsigned i = kB; i <= kD; ++i)
        path[i]->fnPayloadU = receiveGroup;
    enum
    {
        kPressureFirst,
        kCapacityFirst,
        kCancelProducer
    };
    for (unsigned mode = kPressureFirst; mode <= kCancelProducer; ++mode)
    {
        twfSetCase("a pressure-only wait and a producer latched at high water differ at 3000 KiB");
        line_t *line = managedLine();
        for (unsigned i = kB; i <= kD; ++i)
            twfParkPayload(&gate[i], path[i], line, true);
        queueGroup(path[kC], line, true, low, 0);
        queueGroup(path[kB], line, true, middle - low, 0);
        setConsumerHold(line, true, true);
        twfRequire(tunnelProduceUpstream(source, line) == kTunnelFlowWaiting,
                   "producer ignored a consumer hold below high water");
        setConsumerHold(line, true, false);
        twfRequire(managed.produced[true] == 1, "pressure-only wake waited for low water");
        queueGroup(source, line, true, high - middle, 0);
        twfRequire(lineQueuedCost(line, true).charge == high && ! lineQueuedCost(line, true).bytes &&
                       tunnelProduceUpstream(source, line) == kTunnelFlowWaiting &&
                       tunnelWriteUpstream(writer, line) == kTunnelFlowProceed,
                   "exact high water missed empty buffers or blocked the writer that could drain them");
        tunnelHoldUpstreamInput(path[kE], line);
        twfRequire(tunnelWriteUpstream(writer, line) == kTunnelFlowWaiting,
                   "the writer ignored the receiver gate at high water");
        // Change the consumer gate into an advisory hold without
        // granting the waiting writer a turn between the two states.
        setConsumerHold(line, true, true);
        twfRequire(tunnelConsumerPaused(writer, line, true) && tunnelRetryPending(writer, line, true) &&
                       ! managed.writable[true],
                   "opening the first consumer bypassed a consumer hold");
        twfReleasePayload(&gate[kB]);
        twfRequire(lineQueuedCost(line, true).charge == middle && ! tunnelProducerShouldYield(line, true) &&
                       managed.produced[true] == 1 && ! managed.writable[true],
                   "producer ignored the low-water obligation or the writer ignored pressure");
        if (mode == kCapacityFirst)
        {
            twfReleasePayload(&gate[kC]);
            twfRequire(managed.produced[true] == 1 && lineQueuedCost(line, true).charge == low,
                       "low water cleared consumer pressure");
            // Accepted work from another producer refills above low while
            // the consumer is still held. Only a new high can latch again.
            twfParkPayload(&gate[kC], path[kC], line, true);
            queueGroup(path[kB], line, true, middle - low, 0);
        }
        else if (mode == kCancelProducer)
        {
            tunnelCancelUpstreamRetry(source, line);
            twfRequire(! tunnelRetryPending(source, line, true) && tunnelRetryPending(writer, line, true) &&
                           tunnelProduceUpstream(source, line) == kTunnelFlowWaiting,
                       "a replacement job missed the outstanding pressure");
        }
        requireParkedFlow(env);
        setConsumerHold(line, true, false);
        twfRequire(managed.writable[true] == 1 && ! tunnelRetryPending(writer, line, true),
                   "the writer waited for the producer's low-water release");
        if (mode == kPressureFirst)
        {
            twfRequire(managed.produced[true] == 1 && tunnelRetryPending(source, line, true) &&
                           lineQueuedCost(line, true).charge == middle,
                       "release forgot a prior high watermark");
            requireParkedFlow(env);
            twfReleasePayload(&gate[kC]);
            twfRequire(lineQueuedCost(line, true).charge == low, "missed exact low water");
        }
        twfRequire(managed.produced[true] == 2, "cancellation, low water or pressure release lost a producer");
        if (mode != kPressureFirst)
            twfReleasePayload(&gate[kC]);
        twfReleasePayload(&gate[kD]);
        twfRequire(! tunnelConsumerPaused(path[kA], line, true), "queue pacing generated pressure");
        twfRequire(managed.produced[true] == 2 && managed.writable[true] == 1 && twfLineRefCount(line) == 2,
                   "one pacing request produced multiple turns");
        closeHere(source, line);
        managedDeath(line);
    }

    twfSetCase("an admitted batch can cross high water while its producer waits for pressure alone");
    line_t *line = managedLine();
    twfParkPayload(&gate[kC], path[kC], line, true);
    twfParkPayload(&gate[kD], path[kD], line, true);
    queueGroup(path[kC], line, true, middle, 0);
    // B asks A to stop but still owes some already accepted output.
    tunnelHoldPressure(path[kB], line, true);
    twfRequire(tunnelProduceUpstream(source, line) == kTunnelFlowWaiting, "producer did not park for pressure");
    queueGroup(path[kB], line, true, high - middle, 0);
    twfReleasePayload(&gate[kC]);
    tunnelReleaseUpstreamInput(path[kB], line);
    twfRequire(! managed.produced[true] && lineQueuedCost(line, true).charge == middle,
               "the in-flight batch crossed high water without latching the waiting producer");
    requireParkedFlow(env);
    twfReleasePayload(&gate[kD]);
    twfRequire(managed.produced[true] == 1, "draining the admitted batch failed to release the source");
    closeHere(source, line);
    managedDeath(line);

    twfSetCase("a finite logical byte limit and a new binding are rechecked before entering a ready producer");
    line = managedLine();
    buffer_budget_t limited, between;
    bufferbudgetInit(&limited, (buffer_budget_cost_t) {.bytes = 4, .charge = SIZE_MAX});
    bufferbudgetInit(&between, (buffer_budget_cost_t) {.bytes = 6, .charge = SIZE_MAX});
    twfRequire(lineTryRebindBudget(source, line, true, &limited, SIZE_MAX), "limited binding refused");
    twfParkPayload(&gate[kB], path[kB], line, true);
    twfParkPayload(&gate[kC], path[kC], line, true);
    const size_t group = 64U << 10;
    queueGroup(source, line, true, group, 1);
    queueGroup(path[kB], line, true, group, 1);
    twfRequire(tunnelProduceUpstream(source, line) == kTunnelFlowWaiting, "logical high water was ignored");
    // Low water makes the producer ready. A second high-water crossing
    // before entry must relatch even if cost then returns below high.
    wloopEnterOperation();
    twfRequire(lineTryRebindBudget(source, line, true, NULL, SIZE_MAX) &&
                   lineTryRebindBudget(source, line, true, &limited, SIZE_MAX) &&
                   lineTryRebindBudget(source, line, true, &between, SIZE_MAX),
               "rebind lost a parked producer");
    wloopLeaveOperation(env->loop);
    twfRequire(! managed.produced[true] && tunnelRetryPending(source, line, true) &&
                   ! tunnelProducerShouldYield(line, true),
               "ready producer missed high water during a refill before entry");
    twfRequire(lineTryRebindBudget(source, line, true, &limited, 2 * group), "could not limit storage");
    bufferbudgetAssertEmpty(&between);
    twfReleasePayload(&gate[kB]);
    twfRequire(! managed.produced[true] && lineQueuedCost(line, true).bytes == 1,
               "the byte limit released a producer still over its directional low charge");
    requireParkedFlow(env);
    wloopEnterOperation();
    twfRequire(lineTryRebindBudget(source, line, true, &limited, 4 * group) && ! managed.produced[true],
               "ceiling update called the producer inside the binding change");
    wloopLeaveOperation(env->loop);
    twfRequire(managed.produced[true] == 1, "an exact low-water rebind without a dequeue lost its wake");
    twfReleasePayload(&gate[kC]);
    closeHere(source, line);
    bufferbudgetAssertEmpty(&limited);
    managedDeath(line);
    for (unsigned i = kB; i <= kD; ++i)
    {
        path[i]->payloadAdmissionU = NULL;
        path[i]->fnPayloadU = tunnelDefaultUpstreamPayload;
    }
}

static void caseManagedTurns(twf_worker_env_t *env)
{
    twfSetCase("bounded producer turns recheck permission even when every piece can enter inline");
    line_t   *line        = managedLine();
    tunnel_t *source      = path[kA];
    managed.remaining     = kTunnelDispatchQuantum + 2;
    const unsigned before = twfRecycleCount();
    wloopEnterOperation();
    twfRequire(tunnelYieldUpstreamProducer(source, line) == kTunnelFlowWaiting &&
                   tunnelYieldUpstreamProducer(source, line) == kTunnelFlowWaiting && ! managed.produced[true],
               "duplicate yield ran inside its caller");
    setConsumerHold(line, true, true);
    wloopLeaveOperation(env->loop);
    twfRequire(! managed.produced[true] && twfRecycleCount() == before, "producer ran after a late hold");
    requireParkedFlow(env);
    setConsumerHold(line, true, false);
    twfRequire(managed.remaining == 2 && managed.produced[true] == kTunnelDispatchQuantum &&
                   twfRecycleCount() == before + kTunnelDispatchQuantum && ! line->backlog_count &&
                   tunnelRetryPending(source, line, true) && wloopDeferPending(&env->worker.dispatch.wake),
               "unlimited inline output did not respect the decision allowance");
    twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && ! managed.remaining &&
                   managed.produced[true] == kTunnelDispatchQuantum + 2 && ! tunnelRetryPending(source, line, true) &&
                   twfLineRefCount(line) == 2,
               "producer lost its suffix after a yield");
    requireParkedFlow(env);
    closeHere(source, line);
    managedDeath(line);
}

static tunnel_readiness_t checkManagedDatagram(tunnel_t *t, line_t *line, const sbuf_t *buf,
                                               tunnel_payload_plan_t *plan)
{
    checkProtectedState(t, line);
    twfRequire(! sbufGetLength(buf) && ! admission.commits && ! admission.settlements,
               "a parked datagram was changed or charged to its grant");
    plan->slots = 1;
    return capacity_parks ? kPayloadReady : kPayloadBlocked;
}

static void settleManagedDatagram(tunnel_t *t, line_t *line)
{
    twfRequire(admission.delivered && admission.settlements == 1 && ! tunnelInputGated(t, line, true) &&
                   ! tunnelInputReleasing(t, line, true) && ! tunnelReceiverPayloadPending(t, line, true),
               "release preceded the empty datagram's settlement");
    twfRecord(&events, '!');
}

static void caseManagedCapacity(twf_worker_env_t *env)
{
    const tunnel_payload_admission_t rule = {.check = checkManagedDatagram, .park = registerRoom, .cancel = cancelRoom};
    tunnel_t                        *t    = path[kC];
    t->payloadAdmissionU                  = &rule;
    t->fnPayloadU                         = acceptInput;
    for (unsigned wake_first = 0; wake_first < 2; ++wake_first)
    {
        twfSetCase("a managed input release and a capacity wake must both precede the same empty datagram");
        line_t *line   = managedLine();
        admission      = (admission_trace_t) {0};
        capacity_parks = capacity_cancels = 0;
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(line), "127.0.0.1", 53, IP_PROTO_UDP),
                   "invalid datagram endpoint");
        twfRequire(checkedInput(path[kB], line, true, queuedAllocation(64, 0)) == kTunnelPayloadQueued &&
                       capacity_parks == 1 && tunnelInputGated(t, line, true),
                   "empty datagram did not park at admission");
        const size_t charge = lineQueuedCost(line, true).charge;
        tunnelHoldUpstreamInput(t, line);
        if (wake_first)
            tunnelWakePayload(t, line, true);
        else
            tunnelReleaseInputThen(t, line, true, settleManagedDatagram);
        twfRequire(tunnelInputGated(t, line, true) && lineQueuedCost(line, true).charge == charge && charge &&
                       ! admission.commits && ! events.len,
                   "one release cleared both gates, recharged or entered the parked record");
        requireParkedFlow(env);
        if (wake_first)
            tunnelReleaseInputThen(t, line, true, settleManagedDatagram);
        else
            tunnelWakePayload(t, line, true);
        twfRequireEqualText(events.seq, "x!", "empty datagram was lost or released out of order");
        twfRequire(! tunnelConsumerPaused(path[kA], line, true), "an admission wake left pressure set");
        twfRequire(! capacity_cancels && ! lineQueuedCost(line, true).charge && ! line->blocked_inputs,
                   "the admission turn was canceled after entry or retained its charge");
        closeHere(path[kA], line);
        managedDeath(line);
    }
    t->payloadAdmissionU = NULL;
    t->fnPayloadU        = tunnelDefaultUpstreamPayload;
}

#include "tunnel_dispatch_managed_isolation.h"
#include "tunnel_dispatch_managed_lifecycle.h"
#include "tunnel_dispatch_managed_retry.h"

static void caseManagedFlow(void)
{
    twfSetCase("managed normal-line dispatch");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    node_t relay = {.type = (char *) "DispatchRelay", .layer_group = kNodeLayer4, .flags = kNodeFlagStreamRelay};
    for (unsigned i = 0; i < kCount; ++i)
    {
        tunnel_t *t = tunnelCreate(i == kD ? &relay : NULL, 0, sizeof(managed_slot_t));
        twfRequire(t != NULL, "managed fixture tunnel unavailable");
        path[i] = t;
        if (i)
            tunnelBind(path[i - 1], t);
        t->fnInitU       = initUp;
        t->onLineCleanup = managedCleanup;
    }
    path[kA]->fnEstD     = countFiller;
    path[kA]->fnPayloadD = receiveManagedReply;
    path[kE]->fnPayloadU = receiveGroup;

    path[kA]->onRetryUpstream   = observeUpstreamProducer;
    path[kB]->onRetryUpstream   = observeUpstreamWriter;
    path[kC]->onRetryUpstream   = observeUpstreamWriter;
    path[kD]->onRetryUpstream   = observeUpstreamWriter;
    path[kE]->onRetryDownstream = observeDownstreamProducer;
    tunnel_chain_t *chain       = twfChainCreate(path, kCount, false);

    caseSingleManagedJobs(&env);
    caseCombinedHolds(&env);
    caseRequiredControlInput();
    casePressureDecisions(&env);
    caseManagedReplay(&env);
    caseEmptyManagedGate(&env);
    caseAdvisoryHold(&env);
    caseManagedRecheck(&env);
    caseManagedPacing(&env);
    caseManagedTurns(&env);
    caseManagedCapacity(&env);
    caseManagedRetry(&env);
    caseManagedIsolation(&env);
    caseManagedSequential(&env);
    caseManagedBranch();
    caseManagedPacketOverride();
    caseManagedInit();
    caseStartupGates(&env);
    caseManagedTakeover(&env);
    caseMissingManagedWake();
    caseManagedSeal(&env);
    caseManagedReader();
    caseManagedFinish(&env);
    caseDeferredRelease();
    caseManagedTransition(&env);
    caseManagedStop(&env);

    twfChainDestroy(chain);
    for (unsigned i = 0; i < kCount; ++i)
    {
        tunnelDestroy(path[i]);
        path[i] = NULL;
    }
    twfWorkerEnvTeardown(&env);
    filler_count = 0;
    abort_order  = (twf_trace_t) {0};
}
