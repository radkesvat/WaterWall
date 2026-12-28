#include "tunnel_dispatch_internal.h"
#include "tunnel_flow_advanced.h"

bool tunnelDispatchHasRunnableEntries(const line_t *line)
{
    discard dispatchWorker(line);
    return lineRunnableEventCount(line) != 0;
}

bool tunnelDispatchCanStartBatch(const line_t *line)
{
    const tunnel_dispatch_t       *dispatch = &dispatchWorker(line)->dispatch;
    const tunnel_dispatch_frame_t *frame    = dispatch->active;
    // A progress callback is an independent root on its own line. Nested
    // flow handlers and other lines still have to wait for this return.
    return ! dispatch->stopping && lineIsAlive(line) && ! line->aborting &&
           (! frame || (frame->callback && frame->line == line)) && ! dispatch->driving &&
           lineRunnableEventCount(line) == 0;
}

static buffer_budget_cost_t drainableCost(const line_direction_t *dir)
{
    return (buffer_budget_cost_t) {.bytes  = dir->queued.bytes + dir->drainable.bytes,
                                   .charge = dir->queued.charge + dir->drainable.charge};
}

buffer_budget_cost_t lineDrainableCost(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return drainableCost(&line->directions[upstream]);
}

/* Only count what this direction can release. Neither traffic in the other
 * direction nor another line sharing the budget can wake this producer. */
bool dispatchProducerHeld(const line_direction_t *dir, bool resuming)
{
    if (! dir->payloads && ! dir->drainable.charge)
        return false;
    buffer_budget_cost_t limits = dir->budget->limits;
    limits.charge               = min(dir->ceiling, limits.charge);
    const buffer_budget_cost_t backlog = drainableCost(dir);
    return resuming ? ! bufferbudgetAtLowWater(backlog, limits) : bufferbudgetAtHighWater(backlog, limits);
}

bool tunnelProducerShouldYield(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return dispatchProducerHeld(&line->directions[upstream], false);
}

bool tunnelPayloadShouldYield(const line_t *line, bool upstream)
{
    return tunnelProducerShouldYield(line, upstream) ||
           line->directions[upstream].queued.bytes >= kTunnelPayloadHandoffBytes;
}

bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    if (! lineIsAlive(line) || line->aborting)
        return false;
    const tunnel_dispatch_frame_t *frame = getCurrentWorker()->dispatch.active;
    const bool finishing                 = frame && frame->line == line && frame->target == self && frame->finishing;
    /* A transparent relay cannot consume bytes. The first active
     * protocol can, even when its own output is blocked farther on. */
    for (tunnel_t *t = lineNeighbor(line, self, upstream); t; t = lineNeighbor(line, t, upstream))
    {
        const tunnel_input_t *input = slotInput(line, t, upstream);
        // A sealed receiver can still be draining earlier writes. Its
        // gate can never block a new handoff or justify another wake.
        if (input && input->sealed)
            return false;
        if (inputHeld(input) || (input && input->payloads && ! finishing))
            return true;
        if (! tunnelIsTransparentForLine(t, line))
            break;
    }
    return false;
}

bool dispatchMayRun(line_t *line, tunnel_t *owner, bool drain)
{
    if (! lineIsAlive(line) || line->aborting)
        return false;
    const line_slot_extra_t *extra = drain ? slotExtra(line, owner) : NULL;
    if (! extra)
        return lineCanStartWork(line, owner);
    // Both edges can seal while older input still keeps the slot active.
    if (extra->cancel_drain || extra->cleaning)
        return false;
    if (extra->finish != kSlotFinishNone)
        return extra->finish == kSlotFinishActive;
    return lineCanStartWork(line, owner) || extra->local_eof || extra->transition;
}

bool tunnelPressureChanged(tunnel_t *self, line_t *line, bool up)
{
    discard               dispatchWorker(line);
    const tunnel_input_t *input = slotInput(line, self, up);
    return input && (input->notify & kNotifyPressure) &&
           (! tunnelOutputOpen(self, line, up) || input->consumer_paused != input->observed_pause);
}

bool tunnelNotified(tunnel_t *self, line_t *line, bool up, unsigned flags)
{
    const tunnel_dispatch_frame_t *frame = dispatchWorker(line)->dispatch.active;
    return frame && frame->line == line && frame->target == self && (frame->notified[up] & flags);
}

bool tunnelNotifyPending(tunnel_t *self, line_t *line, bool up, unsigned flags)
{
    discard               dispatchWorker(line);
    const tunnel_input_t *input = slotInput(line, self, up);
    return input && (input->notify & flags);
}

/* Read only the state of this line. A protocol combining multiple lines
 * requests a turn on the destination and checks its own association.
 * A parked notification is never itself a runnable event. */
static uint16_t readyNotifications(line_t *line, line_slot_extra_t *extra, bool up)
{
    tunnel_t             *t     = extra->target;
    const tunnel_input_t *input = &extra->input[up];
    unsigned              flags = input->notify;
    if (! flags)
        return 0;
    if (! lineCanStartWork(line, t))
        flags &= dispatchMayRun(line, t, true) ? input->drain_notify : 0;
    if (line->pending_init)
        flags &= ~kNotifyInit;
    if (lineRunnableEventCount(line))
        flags &= ~kNotifyIdle;
    if ((flags & (kNotifyDelivery | kNotifyDeliveryOrParked)) && tunnelDeliveryPending(line, up))
    {
        flags &= ~kNotifyDelivery;
        if (! linePayloadParked(line, up))
            flags &= ~kNotifyDeliveryOrParked;
    }
    if ((flags & kNotifyPressure) && ! tunnelPressureChanged(t, line, up))
        flags &= ~kNotifyPressure;
    if ((flags & (kNotifyGateOpen | kNotifyWritable)) && tunnelOutputOpen(t, line, up))
    {
        if (input->consumer_paused)
            flags &= ~kNotifyWritable;
        if (tunnelNeighborPayloadBlocked(t, line, up))
            flags &= ~(kNotifyGateOpen | kNotifyWritable);
    }
    if ((flags & kNotifyOutputSealed) && ! tunnelOutputSealed(t, line, up))
        flags &= ~kNotifyOutputSealed;
    if ((flags & kNotifyReaderGone) && ! tunnelStreamReaderGone(t, line, up))
        flags &= ~kNotifyReaderGone;
    if (flags & kNotifyCapacity)
    {
        const line_direction_t *dir = &line->directions[up];
        if (dir->payloads >= input->max_pending || dir->queued.bytes >= kTunnelPayloadHandoffBytes ||
            dispatchProducerHeld(dir, true))
            flags &= ~kNotifyCapacity;
    }
    return (uint16_t) flags;
}

static bool retryReady(line_t *line, line_slot_extra_t *extra, bool up)
{
    tunnel_t             *t     = extra->target;
    const tunnel_input_t *input = &extra->input[up];
    if (! input->notify_resume || ! dispatchMayRun(line, t, input->retry_drain))
        return false;
    // The surviving writer must also resolve a lost output. The listener
    // can start observing EOF while ordinary reads remain paused.
    if (! tunnelOutputOpen(t, line, up) || (input->wake_for_eof_watch && line->watch_eof_while_paused))
        return true;
    return ! input->consumer_paused && ! input->capacity_limited &&
           (! input->writer || ! tunnelNeighborPayloadBlocked(t, line, up));
}

static bool releaseReady(line_t *line, line_slot_extra_t *extra, bool up)
{
    const tunnel_input_t *input = &extra->input[up];
    // The startup replay gate alone cannot delay release of an empty input.
    return input->release_pending && ! input->payloads && ! input->capacity &&
           ! (input->gates & (kInputHold | kInputCallback)) && ! (up && extra->hold_uploads) &&
           dispatchMayRun(line, extra->target, true);
}

static bool resumeReady(line_t *line, line_slot_extra_t *extra, bool up)
{
    const tunnel_input_t *input = &extra->input[up];
    return input->resume_input && ! input->discard_payloads && (input->gates & kInputCallback) &&
           lineCanStartWork(line, extra->target);
}

static bool interested(const tunnel_input_t *input)
{
    return input->notify_resume || input->resume_input || input->release_pending || input->notify;
}

static line_slot_extra_t *firstReady(line_t *line)
{
    struct list_node *node;
    list_for_each(node, &line->progress_slots)
    {
        line_slot_extra_t *extra = list_entry(node, line_slot_extra_t, progress);
        for (unsigned up = 0; up < 2; ++up)
            if (releaseReady(line, extra, up) || retryReady(line, extra, up) || resumeReady(line, extra, up) ||
                readyNotifications(line, extra, up))
                return extra;
    }
    return NULL;
}

void dispatchWakeProgress(line_t *line)
{
    if (line->progress_ready || ! queueHasEntries(&line->progress_slots) || line->aborting)
        return;
    worker_t *worker = getCurrentWorker();
    if (worker->dispatch.stopping || ! firstReady(line))
        return;
    line->progress_ready = true;
    list_move_tail(&line->progress_link, queueHead(&worker->dispatch.progress_ready));
    dispatchRequestBoundary(worker);
}

/* Slot ownership pins a normal line until revocation. Packet lines live
 * through worker drain. One worker link covers all slots on either kind
 * of line, including requests parked until shutdown. */
void dispatchRefreshProgress(line_t *line, line_slot_extra_t *extra)
{
    if (interested(&extra->input[0]) || interested(&extra->input[1]))
    {
        if (! extra->progress.next)
            list_add_tail(&extra->progress, queueHead(&line->progress_slots));
        if (! line->progress_link.next)
            list_add_tail(&line->progress_link, queueHead(&getCurrentWorker()->dispatch.progress_parked));
        dispatchWakeProgress(line);
        return;
    }
    dispatchUnlink(&extra->progress);
    if (! queueHasEntries(&line->progress_slots))
    {
        dispatchUnlink(&line->progress_link);
        line->progress_ready = false;
    }
}

static void releasePacketSlot(line_t *line, line_slot_extra_t *extra)
{
    if (line->is_packet_line && ! extra->progress.next && ! extra->input[0].pending && ! extra->input[1].pending)
        releaseSlotExtra(line, extra->target);
}

void tunnelCancelNotify(tunnel_t *self, line_t *line, bool up, unsigned flags)
{
    discard            dispatchWorker(line);
    line_slot_extra_t *extra = slotExtra(line, self);
    if (! extra)
        return;
    tunnel_input_t *input = &extra->input[up];
    input->notify &= ~flags;
    input->drain_notify &= ~flags;
    dispatchRefreshProgress(line, extra);
    releasePacketSlot(line, extra);
}

static bool requestNotification(tunnel_t *self, line_t *line, bool up, bool drain, uint16_t flag, size_t max_pending)
{
    worker_t *worker = dispatchWorker(line);
    if ((! line->creator && ! line->is_packet_line) || ! self->onProtocolProgress || worker->dispatch.stopping ||
        wloopIsQuiescing(worker->loop) || ! dispatchMayRun(line, self, drain) || ! tunnelDispatchHasTime(line))
        return false;
    if (line->is_packet_line && (drain || ! (flag & (kNotifyTurn | kNotifyDelivery | kNotifyIdle))))
        return false;
    line_slot_extra_t *extra = ensureSlotExtra(line, self);
    tunnel_input_t    *input = &extra->input[up];
    if (flag == kNotifyPressure)
        input->observed_pause = input->consumer_paused;
    if (flag == kNotifyCapacity)
        input->max_pending = max_pending;
    input->notify |= flag;
    if (drain)
        input->drain_notify |= flag;
    dispatchRefreshProgress(line, extra);
    if (! worker->dispatch.active && ! worker->dispatch.driving)
        wloopRequestBoundary(worker->loop);
    return true;
}

bool tunnelRequestTurn(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyTurn, 0);
}

bool tunnelNotifyInit(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyInit, 0);
}

bool tunnelNotifyDelivery(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyDelivery, 0);
}

bool tunnelNotifyDeliveryOrParked(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyDeliveryOrParked, 0);
}

bool tunnelNotifyPressure(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyPressure, 0);
}

bool tunnelNotifyGateOpen(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyGateOpen, 0);
}

bool tunnelNotifyWritable(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyWritable, 0);
}

bool tunnelNotifyOutputSealed(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyOutputSealed, 0);
}

bool tunnelNotifyReaderGone(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyReaderGone, 0);
}

bool tunnelNotifyCapacity(tunnel_t *self, line_t *line, bool up, bool drain, size_t max_pending)
{
    assert(max_pending);
    return requestNotification(self, line, up, drain, kNotifyCapacity, max_pending);
}

bool tunnelNotifyIdle(tunnel_t *self, line_t *line, bool up, bool drain)
{
    return requestNotification(self, line, up, drain, kNotifyIdle, 0);
}

/* A protected root can invoke exactly one retry, release or protocol
 * hook. Recompute before entry, clear the selected bits first and never
 * touch a slot after calling its owner. */
static void runProgress(void *userdata)
{
    line_slot_extra_t       *extra = userdata;
    tunnel_dispatch_frame_t *frame = getCurrentWorker()->dispatch.active;
    line_t                  *line  = frame->line;
    tunnel_t                *t     = extra->target;
    list_move_tail(&extra->progress, &line->progress_slots);
    // A repeatedly yielding producer must not starve a protocol wake
    // or the other direction. Rotate across the two sides and the hook.
    for (unsigned i = 0; i < 3; ++i)
    {
        unsigned turn    = extra->next_turn;
        extra->next_turn = (turn + 1) % 3;
        if (turn == 2)
        {
            frame->notified[0] = readyNotifications(line, extra, false);
            frame->notified[1] = readyNotifications(line, extra, true);
            if (frame->notified[0] || frame->notified[1])
                break;
            continue;
        }
        bool            up    = turn != 0;
        tunnel_input_t *input = &extra->input[up];
        if (releaseReady(line, extra, up))
        {
            input->release_pending = false;
            dispatchRefreshProgress(line, extra);
            dispatchReleaseInput(t, line, up);
            return;
        }
        // A pending writer still owns the handoff. Let its ready hook
        // join an input wake from this batch before reopening the cursor.
        // Otherwise the first resume can only see Waiting and block again.
        const bool retry = retryReady(line, extra, up);
        if (resumeReady(line, extra, up) && ! (retry && input->writer))
        {
            input->resume_input = false;
            dispatchRefreshProgress(line, extra);
            dispatchResumeInput(frame, up);
            return;
        }
        if (retry)
        {
            input->notify_resume = false;
            dispatchRefreshProgress(line, extra);
            (up ? t->onRetryUpstream : t->onRetryDownstream)(t, line);
            return;
        }
    }
    assert(frame->notified[0] || frame->notified[1]);
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_input_t *input = &extra->input[up];
        input->notify &= ~frame->notified[up];
        input->drain_notify &= input->notify;
    }
    dispatchRefreshProgress(line, extra);
    releasePacketSlot(line, extra);
    t->onProtocolProgress(t, line);
}

void dispatchRunProgress(tunnel_dispatch_t *dispatch)
{
    line_t *line = list_first_entry(&dispatch->progress_ready, line_t, progress_link);
    list_move_tail(&line->progress_link, queueHead(&dispatch->progress_parked));
    line->progress_ready = false;
    if (! tunnelDispatchHasTime(line))
        return;
    line_slot_extra_t *extra = firstReady(line);
    if (! extra)
        return; // A transient level or fresh queued work withdrew the turn.
    lineRef(line);
    dispatchRunCallback(line, extra->target, runProgress, extra);
    dispatchWakeProgress(line);
    lineUnref(line);
}

void dispatchRevokeSlot(line_t *line, line_slot_extra_t *extra, progress_revocation_t mode)
{
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_input_t *input = &extra->input[up];
        if (mode != kRevokeDrains)
            input->resume_input = false;
        if (mode == kRevokeOrdinary)
        {
            input->notify_resume &= input->retry_drain;
            input->notify &= input->drain_notify;
            continue;
        }
        input->notify_resume &= mode == kRevokeDrains && ! input->retry_drain;
        input->notify &= mode == kRevokeDrains ? ~input->drain_notify : 0;
        input->drain_notify    = 0;
        input->release_pending = false;
        input->released        = NULL;
    }
    dispatchRefreshProgress(line, extra);
    if (mode != kRevokeOrdinary)
        while (queueHasEntries(&extra->drains))
            tunnelCancelDrain(list_first_entry(&extra->drains, tunnel_drain_t, node));
}

static void cancelProgressQueue(struct list_head *queue)
{
    while (queueHasEntries(queue))
    {
        line_t *line = list_first_entry(queue, line_t, progress_link);
        while (queueHasEntries(&line->progress_slots))
        {
            line_slot_extra_t *extra = list_first_entry(&line->progress_slots, line_slot_extra_t, progress);
            dispatchRevokeSlot(line, extra, kRevokeAll);
            releasePacketSlot(line, extra);
        }
    }
}

void dispatchCancelProgress(tunnel_dispatch_t *dispatch)
{
    cancelProgressQueue(&dispatch->progress_ready);
    cancelProgressQueue(&dispatch->progress_parked);
}

bool tunnelRetainDrain(tunnel_t *self, line_t *line, tunnel_drain_t *token)
{
    worker_t *worker = dispatchWorker(line);
    assert(self && ! line->is_packet_line);
    if (worker->dispatch.stopping || wloopIsQuiescing(worker->loop) || ! dispatchMayRun(line, self, true) ||
        ! tunnelDispatchHasTime(line))
        return false;
    if (token->line)
        return token->line == line && token->owner == self;
    lineRef(line);
    token->owner = self;
    token->line  = line;
    list_add_tail(&token->node, queueHead(&ensureSlotExtra(line, self)->drains));
    return true;
}

void tunnelCancelDrain(tunnel_drain_t *token)
{
    line_t *line = token->line;
    if (line)
    {
        discard dispatchWorker(line);
        list_del(&token->node);
        *token = (tunnel_drain_t) {0};
        lineUnref(line);
    }
}

bool tunnelRunDrain(tunnel_drain_t *token, TunnelDrainFn run, void *userdata)
{
    line_t *line = token->line;
    if (! line)
        return false;
    tunnel_t *owner  = token->owner;
    worker_t *worker = dispatchWorker(line);
    wloopEnterOperation();
    list_del(&token->node);
    *token           = (tunnel_drain_t) {0};
    const bool valid = ! worker->dispatch.stopping && ! wloopIsQuiescing(worker->loop) &&
                       dispatchMayRun(line, owner, true) && tunnelDispatchHasTime(line);
    if (valid)
        dispatchRunCallback(line, owner, run, userdata);
    lineUnref(line);
    wloopLeaveOperation(worker->loop);
    return valid;
}
