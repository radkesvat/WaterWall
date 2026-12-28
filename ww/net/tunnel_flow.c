#include "tunnel_dispatch_internal.h"
#include "tunnel_flow_advanced.h"

typedef enum
{
    kProgressProducer,
    kProgressWriter
} progress_role_t;

typedef enum
{
    kProgressCheck,
    kProgressYield,
    kProgressDrain,
    kProgressListenerRead
} progress_request_t;

static worker_t *flowWorker(line_t *line)
{
    worker_t *worker = dispatchWorker(line);
    if (UNLIKELY(line->is_packet_line || ! line->creator))
    {
        LOGF("Flow control requires a registered normal line");
        abortProgramNow(1);
    }
    return worker;
}

bool tunnelConsumerPaused(tunnel_t *self, line_t *line, bool upstream)
{
    discard               flowWorker(line);
    const tunnel_input_t *input = slotInput(line, self, upstream);
    return input && input->consumer_paused;
}

bool tunnelInputHeld(tunnel_t *self, line_t *line, bool upstream)
{
    discard               flowWorker(line);
    const tunnel_input_t *input = slotInput(line, self, upstream);
    return input != NULL && (input->gates & (kInputHold | kInputCallback));
}

bool tunnelInputAwaitingResume(tunnel_t *self, line_t *line, bool upstream)
{
    discard               flowWorker(line);
    const tunnel_input_t *input = slotInput(line, self, upstream);
    return input && (input->gates & kInputCallback);
}

bool tunnelInputGated(tunnel_t *self, line_t *line, bool upstream)
{
    discard flowWorker(line);
    return inputHeld(slotInput(line, self, upstream));
}

bool tunnelInputReleasing(tunnel_t *self, line_t *line, bool upstream)
{
    discard               flowWorker(line);
    const tunnel_input_t *input = slotInput(line, self, upstream);
    return input && input->release_pending;
}

bool tunnelRetryPending(tunnel_t *self, line_t *line, bool upstream)
{
    discard               flowWorker(line);
    const tunnel_input_t *input = slotInput(line, self, upstream);
    return input && input->notify_resume;
}

void lineSetWatchEOFWhilePaused(line_t *line, bool watch)
{
    worker_t *worker = flowWorker(line);
    if (line->watch_eof_while_paused == watch)
        return;
    line->watch_eof_while_paused = watch;
    if (watch)
    {
        dispatchWakeProgress(line);
        wloopRequestBoundary(worker->loop);
    }
}

/* The consumer bit is the next receiver's effective level, in DATA
 * direction. A local hold never prevents a writer draining its own output. */
static bool effectivePause(const tunnel_input_t *input)
{
    return input && (input->local_paused || (input->gates & kInputCallback) ||
                     (input->consumer_paused && ! input->require_control));
}

/* Walk the selected route back toward the producer. Stop at an unchanged
 * level, a closed edge or an unattached slot. No tunnel receives an event.
 * A startup gate is the last hop because replay retains a local hold
 * or its source edge has already closed. */
static void propagate(line_t *line, tunnel_t *receiver, bool up)
{
    const tunnel_input_t *input  = slotInput(line, receiver, up);
    const bool            paused = effectivePause(input);
    while (! input || ! input->sealed)
    {
        tunnel_t *source = lineNeighbor(line, receiver, ! up);
        if (! source || ! lineTunnelIsAttached(line, source))
            break;
        tunnel_input_t *next = slotInput(line, source, up);
        if ((next && next->consumer_paused) == paused)
            break;
        if (! next)
            next = &ensureSlotExtra(line, source)->input[up];
        next->consumer_paused = paused;
        if (next->startup_replay)
            dispatchSetInputGate(line, source, up, kInputReplay, paused);
        if (next->local_paused || (next->gates & kInputCallback) || next->require_control)
            break;
        receiver = source;
        input    = next;
    }
    dispatchWakeProgress(line);
}

/* Init extends the route on the upstream side only. A downstream
 * hold can predate the selected successor, including during queued Init. */
void dispatchFlowAttach(line_t *line, tunnel_t *receiver, tunnel_t *predecessor)
{
    const tunnel_input_t *input = slotInput(line, predecessor, false);
    if (effectivePause(input) && ! input->sealed)
        ensureSlotExtra(line, receiver)->input[false].consumer_paused = true;
}

void tunnelRequireControlInput(tunnel_t *self, line_t *line, bool up, bool required)
{
    worker_t *worker = flowWorker(line);
    if (line->aborting || worker->dispatch.stopping || wloopIsQuiescing(worker->loop))
        return;
    assert(lineTunnelIsAttached(line, self) && tunnelIsEnabledForLine(self, line));
    tunnel_input_t *input = &ensureSlotExtra(line, self)->input[up];
    if (input->require_control == required)
        return;
    wloopEnterOperation();
    input->require_control = required;
    if (input->consumer_paused && ! input->local_paused)
        propagate(line, self, up);
    wloopLeaveOperation(worker->loop);
}

/* A renewed hold or a departed producer invalidates the completion.
 * The independent output retry still belongs to the writer. */
static void cancelRelease(line_t *line, line_slot_extra_t *extra, bool up)
{
    tunnel_input_t *input = &extra->input[up];
    if (input->release_pending)
    {
        input->release_pending = false;
        input->released        = NULL;
        dispatchRefreshProgress(line, extra);
    }
}

/* Sealing the input loses its producer, and the same edge was the
 * consumer of data in the other direction. Preserve local input gates. */
void dispatchFlowSealed(line_t *line, line_slot_extra_t *extra, bool up)
{
    cancelRelease(line, extra, up);
    tunnel_input_t *output = &extra->input[! up];
    if (output->consumer_paused)
    {
        output->consumer_paused = false;
        if (output->startup_replay)
            dispatchSetInputGate(line, extra->target, ! up, kInputReplay, false);
        propagate(line, extra->target, ! up);
    }
}

void dispatchFlowRetire(line_t *line, line_slot_extra_t *extra, bool transparent)
{
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_input_t *input = &extra->input[up];
        input->local_paused = input->require_control = input->startup_replay = false;
        if (transparent)
            propagate(line, extra->target, up);
        assert(! input->release_pending && ! input->notify_resume && ! input->notify);
    }
}

static void holdInput(tunnel_t *self, line_t *line, bool up, bool gate)
{
    worker_t *worker = flowWorker(line);
    if (line->aborting || worker->dispatch.stopping || wloopIsQuiescing(worker->loop))
        return;
    assert(lineTunnelIsAttached(line, self) && tunnelIsEnabledForLine(self, line));
    wloopEnterOperation();
    line_slot_extra_t *extra = ensureSlotExtra(line, self);
    tunnel_input_t    *input = &extra->input[up];
    cancelRelease(line, extra, up);
    if (! input->local_paused)
    {
        input->local_paused = true;
        propagate(line, self, up);
    }
    dispatchSetInputGate(line, self, up, kInputHold, gate);
    if (input->startup_replay)
    {
        input->startup_replay = false;
        dispatchSetInputGate(line, self, up, kInputReplay, false);
    }
    wloopLeaveOperation(worker->loop);
}

void tunnelHoldInput(tunnel_t *self, line_t *line, bool upstream)
{
    holdInput(self, line, upstream, true);
}

void tunnelHoldPressure(tunnel_t *self, line_t *line, bool upstream)
{
    holdInput(self, line, upstream, false);
}

void dispatchReleaseInput(tunnel_t *t, line_t *line, bool up)
{
    tunnel_input_t  *input = slotInput(line, t, up);
    TunnelProgressFn done  = input->released;
    input->released        = NULL;
    input->startup_replay  = false;
    dispatchSetInputGate(line, t, up, kInputReplay, false);
    input->local_paused = false;
    propagate(line, t, up);
    if (done && lineCanStartWork(line, t) && ! tunnelOutputSealed(t, line, ! up))
        done(t, line);
}

static void releaseInput(tunnel_t *self, line_t *line, bool up, TunnelProgressFn done, bool startup)
{
    worker_t       *worker = flowWorker(line);
    tunnel_input_t *input  = slotInput(line, self, up);
    if (! input || ! input->local_paused || line->aborting || tunnelInputReleasing(self, line, up))
        return;

    wloopEnterOperation();
    // EOF can arrive before negotiation finishes. The source no longer
    // needs a completion, but its earlier uploads still obey the consumer.
    if (startup)
    {
        assert(up);
        input->startup_replay = true;
        dispatchSetInputGate(line, self, up, kInputReplay, input->consumer_paused);
    }
    // With no replay or completion there is nothing to schedule. In
    // particular, a transient hold inside one callback leaves no history.
    if ((input->payloads || done || startup) && ! worker->dispatch.stopping && ! wloopIsQuiescing(worker->loop) &&
        dispatchMayRun(line, self, true) && tunnelCanSend(self, line, ! up))
    {
        // The last dequeue precedes receiver entry. A rehold in that
        // callback must cancel the release before the source can resume.
        input->release_pending = true;
        input->released        = done;
        dispatchRefreshProgress(line, slotExtra(line, self));
    }
    else
    {
        input->local_paused = false;
        propagate(line, self, up);
    }
    dispatchSetInputGate(line, self, up, kInputHold, false);
    wloopLeaveOperation(worker->loop);
}

void tunnelReleaseStartupInputThen(tunnel_t *self, line_t *line, TunnelProgressFn done)
{
    releaseInput(self, line, true, done, true);
}

void tunnelReleaseInputThen(tunnel_t *self, line_t *line, bool up, TunnelProgressFn done)
{
    releaseInput(self, line, up, done, false);
}

void tunnelReleaseInput(tunnel_t *self, line_t *line, bool upstream)
{
    tunnelReleaseInputThen(self, line, upstream, NULL);
}

/* Handler readiness and explicit pressure are separate. On Ready transfer
 * the last automatic hold to the ordinary replay path, so a reblock on
 * the next queued item cannot briefly restart an upstream producer. */
void dispatchApplyInputResult(tunnel_t *self, line_t *line, bool up, input_result_t result)
{
    tunnel_input_t *input   = slotInput(line, self, up);
    const bool      blocked = input && (input->gates & kInputCallback);
    if (result == kInputBlocked)
    {
        if (! blocked)
        {
            dispatchSetInputGate(line, self, up, kInputCallback, true);
            propagate(line, self, up);
        }
        return;
    }
    if (! blocked)
        return;

    input->resume_input = false;
    const bool release  = ! input->local_paused;
    if (release)
        input->local_paused = true;
    dispatchSetInputGate(line, self, up, kInputCallback, false);
    if (release)
        releaseInput(self, line, up, NULL, false);
    dispatchRefreshProgress(line, slotExtra(line, self));
}

void tunnelResumeInput(tunnel_t *self, line_t *line, bool up)
{
    worker_t *worker = flowWorker(line);
    if (! tunnelDispatchAdmitCallback(line, self))
        return;
    tunnel_input_t *input = slotInput(line, self, up);
    if (! input || ! (input->gates & kInputCallback) || input->resume_input || input->discard_payloads)
        return;
    input->resume_input = true;
    dispatchRefreshProgress(line, slotExtra(line, self));
    if (! worker->dispatch.active && ! worker->dispatch.driving)
        wloopRequestBoundary(worker->loop);
}

void tunnelYieldInput(tunnel_t *self, line_t *line, bool up)
{
    tunnel_dispatch_frame_t *frame = flowWorker(line)->dispatch.active;
    assert(frame && frame->line == line && frame->target == self && frame->kind == kTunnelFlowPayload &&
           frame->upstream == up && frame->opened[up]);
    discard self;
    discard up;
    frame->yield_input = true;
}

/* Ready producers still own their hysteresis while waiting for a worker
 * turn. Observe even a short excursion through low or high water before
 * a receiver refills this direction. Never inspect another slot's state. */
void dispatchUpdateProducerLimits(line_t *line, bool up)
{
    line_direction_t *dir = &line->directions[up];
    if (! queueHasEntries(&line->progress_slots))
        return;
    struct list_node *node;
    list_for_each(node, &line->progress_slots)
    {
        tunnel_input_t *input = &list_entry(node, line_slot_extra_t, progress)->input[up];
        if (input->notify_resume && ! input->writer)
            input->capacity_limited = dispatchProducerHeld(dir, input->capacity_limited);
    }
}

static bool waitForConsumer(tunnel_t *self, line_t *line, bool up, progress_role_t role)
{
    return tunnelConsumerPaused(self, line, up) ||
           (role == kProgressWriter && tunnelNeighborPayloadBlocked(self, line, up));
}

static tunnel_progress_t checkProgress(tunnel_t *self, line_t *line, bool up, progress_role_t role,
                                       progress_request_t request)
{
    const bool drain  = request == kProgressDrain;
    worker_t  *worker = flowWorker(line);
    if (worker->dispatch.stopping || wloopIsQuiescing(worker->loop) || ! dispatchMayRun(line, self, drain))
        return kTunnelFlowStopped;

    tunnel_input_t *input = slotInput(line, self, up);
    if (input && input->notify_resume)
    {
        // A seal makes the pending turn responsible for reporting output
        // loss. A timer in this batch must not settle the same job first.
        if (! tunnelDispatchHasTime(line))
            return kTunnelFlowStopped;
        // Even an immediately eligible operation cannot take another
        // role's turn. Both roles use the same directional callback.
        if (UNLIKELY(input->writer != (role == kProgressWriter)))
        {
            tunnelFailLine(self, line);
            return kTunnelFlowStopped;
        }
        // The owner can explicitly retain this very handoff for a queued
        // close. Keep its place and never demote it on an ordinary retry.
        if (drain)
            input->retry_drain = true;
        return kTunnelFlowWaiting;
    }
    if (! tunnelCanSend(self, line, up))
        return kTunnelFlowStopped;

    line_direction_t *dir      = &line->directions[up];
    const bool        capacity = role == kProgressProducer && dispatchProducerHeld(dir, false);
    if (request != kProgressYield && ! capacity && ! waitForConsumer(self, line, up, role))
        return kTunnelFlowProceed;

    if (UNLIKELY(! (up ? self->onRetryUpstream : self->onRetryDownstream)))
    {
        // Waiting without a wake would strand accepted work indefinitely.
        tunnelFailLine(self, line);
        return kTunnelFlowStopped;
    }
    line_slot_extra_t *extra  = ensureSlotExtra(line, self);
    input                     = &extra->input[up];
    input->notify_resume      = true;
    input->writer             = role == kProgressWriter;
    input->retry_drain        = drain;
    input->capacity_limited   = capacity;
    input->wake_for_eof_watch = request == kProgressListenerRead && ! line->watch_eof_while_paused;
    dispatchRefreshProgress(line, extra);
    if (! worker->dispatch.active && ! worker->dispatch.driving)
        wloopRequestBoundary(worker->loop);
    return kTunnelFlowWaiting;
}

tunnel_progress_t tunnelProduce(tunnel_t *self, line_t *line, bool upstream)
{
    return checkProgress(self, line, upstream, kProgressProducer, kProgressCheck);
}

tunnel_progress_t tunnelWrite(tunnel_t *self, line_t *line, bool upstream)
{
    return checkProgress(self, line, upstream, kProgressWriter, kProgressCheck);
}

tunnel_progress_t tunnelCheckListenerRead(tunnel_t *self, line_t *line)
{
    assert(self == line->creator);
    return checkProgress(self, line, true, kProgressWriter, kProgressListenerRead);
}

tunnel_progress_t tunnelWriteDrain(tunnel_t *self, line_t *line, bool upstream)
{
    return checkProgress(self, line, upstream, kProgressWriter, kProgressDrain);
}

tunnel_progress_t tunnelYieldProducer(tunnel_t *self, line_t *line, bool upstream)
{
    return checkProgress(self, line, upstream, kProgressProducer, kProgressYield);
}

tunnel_progress_t tunnelYieldWriter(tunnel_t *self, line_t *line, bool upstream)
{
    return checkProgress(self, line, upstream, kProgressWriter, kProgressYield);
}

void tunnelCancelRetry(tunnel_t *self, line_t *line, bool upstream)
{
    discard            flowWorker(line);
    line_slot_extra_t *extra = slotExtra(line, self);
    if (extra && extra->input[upstream].notify_resume)
    {
        extra->input[upstream].notify_resume = false;
        dispatchRefreshProgress(line, extra);
    }
}
