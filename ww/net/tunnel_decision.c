#include "tunnel_dispatch_internal.h"

bool tunnelDispatchHasRunnableEntries(const line_t *line)
{
    discard dispatchWorker(line);
    return lineRunnableEventCount(line) != 0;
}

bool tunnelDispatchCanStartBatch(const line_t *line)
{
    const tunnel_dispatch_t       *dispatch = &dispatchWorker(line)->dispatch;
    const tunnel_dispatch_frame_t *frame    = dispatch->active;
    // A scoped decision is an independent root on its own line. Nested
    // flow handlers and other lines still have to wait for this return.
    return ! dispatch->stopping && lineIsAlive(line) && ! line->aborting &&
           (! frame || (frame->callback && frame->line == line)) && ! dispatch->driving &&
           lineRunnableEventCount(line) == 0;
}

/* Only count what this direction can release. Neither traffic in the other
 * direction nor another line sharing the budget can wake this producer. */
static bool producerHeld(const line_direction_t *dir, bool resuming)
{
    if (! dir->payloads)
        return false;
    buffer_budget_cost_t limits = dir->budget->limits;
    limits.charge               = min(dir->ceiling, limits.charge);
    return resuming ? ! bufferbudgetAtLowWater(dir->queued, limits) : bufferbudgetAtHighWater(dir->queued, limits);
}

bool tunnelProducerShouldYield(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return producerHeld(&line->directions[upstream], false);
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
        if (inputHeld(input) || (input && input->payloads && ! finishing))
            return true;
        if (! tunnelIsTransparentForLine(t, line))
            break;
    }
    return false;
}

bool tunnelPressurePending(tunnel_t *self, line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    if (line->aborting || ! lineIsAlive(line))
        return false;
    /* Walk only selected edges back from which a reaction can return.
     * Each relay accounts for its own pending Pause or Resume. */
    for (tunnel_t *t = self; t != NULL && lineTunnelIsAttached(line, t); t = lineNeighbor(line, t, upstream))
    {
        const tunnel_input_t *input = slotInput(line, t, ! upstream);
        if (! input)
            continue;
        if (input->pressure || input->withdraw)
            return true;
        if (input->sealed)
            break;
    }
    return false;
}

static bool mayRun(line_t *line, tunnel_t *owner, bool drain)
{
    if (! lineIsAlive(line) || line->aborting)
        return false;
    if (owner == NULL)
        return true;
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

static line_t *waitingFor(const tunnel_feedback_wait_t *item)
{
    line_t    *line = item->line;
    const bool up   = item->upstream;
    if (! mayRun(line, item->receiver, item->drain))
        return NULL;
    switch (item->kind)
    {
    case kTunnelDecisionReady:
        return NULL;
    case kTunnelDecisionInit:
        return line->pending_init ? line : NULL;
    case kTunnelDecisionProducer:
        if (item->companion)
        {
            line = item->companion;
            if (line->directions[up].payloads >= item->max_pending ||
                line->directions[up].queued.bytes >= kTunnelPayloadHandoffBytes)
                return line;
        }
        return producerHeld(&line->directions[up], true) ? line : NULL;
    case kTunnelDecisionInputDrained:
        return tunnelReceiverPayloadPending(item->receiver, line, up) ? line : NULL;
    case kTunnelDecisionOutputSealed:
        return tunnelOutputSealed(item->receiver, line, up) ? NULL : line;
    case kTunnelDecisionStreamReaderGone:
        return tunnelStreamReaderGone(item->receiver, line, up) ? NULL : line;
    case kTunnelDecisionWritable:
        if (tunnelNeighborPayloadBlocked(item->receiver, line, up))
            return line;
        return tunnelPressurePending(item->receiver, line, up) ? line : NULL;
    case kTunnelDecisionPressure:
        return tunnelPressurePending(item->receiver, line, up) ? line : NULL;
    case kTunnelDecisionDeliveryOrParked:
        return ! linePayloadParked(line, up) && tunnelDeliveryPending(line, up) ? line : NULL;
    case kTunnelDecisionDelivery:
        if (item->companion)
        {
            if (lineRunnableEventCount(line))
                return line;
            line = item->companion;
        }
        return tunnelDeliveryPending(line, up) ? line : NULL;
    }
    return NULL;
}

/* Only eligible decisions compete for the worker allowance. Park on the
 * one dependency currently blocking progress. Recheck both on entry. */
static void scheduleFeedback(worker_t *worker, tunnel_feedback_wait_t *item, line_t *pending)
{
    if (pending)
        list_add_tail(&item->node, queueHead(&pending->feedback_waiters));
    else
    {
        list_add_tail(&item->node, queueHead(&worker->dispatch.feedback_ready));
        dispatchRequestBoundary(worker);
    }
}

void dispatchWakeDecisions(line_t *line)
{
    if (! queueHasEntries(&line->feedback_waiters))
        return;
    worker_t *worker = getCurrentWorker();
    if (worker->dispatch.stopping)
        return;
    struct list_node *node, *next;
    list_for_each_safe(node, next, &line->feedback_waiters)
    {
        tunnel_feedback_wait_t *item = list_entry(node, tunnel_feedback_wait_t, node);
        line_t                 *pending = waitingFor(item);
        if (pending != line)
        {
            list_del(node);
            scheduleFeedback(worker, item, pending);
        }
    }
}

static line_t *unlinkFeedback(tunnel_feedback_wait_t *item)
{
    line_t *line = item->line;
    discard dispatchWorker(line);
    list_del(&item->node);
    list_del(&item->inventory);
    dispatchUnlink(&item->owner_link);
    *item = (tunnel_feedback_wait_t) {0};
    return line;
}

void tunnelCancelFeedback(tunnel_feedback_wait_t *item)
{
    if (tunnelFeedbackPending(item))
    {
        line_t *companion = item->companion;
        lineUnref(unlinkFeedback(item));
        if (companion != NULL)
            lineUnref(companion);
    }
}

/* Compare the decision independently of the current queue links. */
static bool sameFeedbackRequest(const tunnel_feedback_wait_t *a, const tunnel_feedback_wait_t *b)
{
    return a->line == b->line && a->companion == b->companion && a->receiver == b->receiver && a->kind == b->kind &&
           a->drain == b->drain && a->upstream == b->upstream && a->max_pending == b->max_pending && a->run == b->run &&
           a->userdata == b->userdata;
}

static bool afterFeedback(tunnel_feedback_wait_t *item, tunnel_feedback_wait_t request)
{
    assert(item != NULL && request.run != NULL);
    line_t            *line      = request.line;
    line_t            *companion = request.companion;
    worker_t          *worker    = dispatchWorker(line);
    tunnel_dispatch_t *dispatch  = &worker->dispatch;
    wloop_t           *loop      = worker->loop;
    if (dispatch->stopping || wloopIsQuiescing(loop) || ! mayRun(line, request.receiver, request.drain) ||
        ! tunnelDispatchHasTime(line))
        return false;
    if (companion != NULL &&
        (dispatchWorker(companion) != worker || ! lineIsAlive(companion) || ! tunnelDispatchHasTime(companion)))
        return false;
    if (tunnelFeedbackPending(item))
        return sameFeedbackRequest(item, &request);

    lineRef(line);
    if (companion != NULL)
        lineRef(companion);
    *item = request;
    list_add_tail(&item->inventory, queueHead(&dispatch->decisions));
    if (item->receiver)
        list_add_tail(&item->owner_link, queueHead(&ensureSlotExtra(line, item->receiver)->decisions));
    scheduleFeedback(worker, item, waitingFor(item));
    if (dispatch->active == NULL && ! dispatch->driving)
        wloopRequestBoundary(loop);
    return true;
}

bool tunnelContinue(line_t *line, tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata)
{
    return afterFeedback(
        item, (tunnel_feedback_wait_t) {.line = line, .kind = kTunnelDecisionReady, .run = run, .userdata = userdata});
}

bool tunnelContinueProducer(tunnel_t *owner, line_t *source, line_t *target, bool upstream, size_t max_pending,
                            tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata)
{
    assert(owner && ! source->is_packet_line && target && ! target->is_packet_line && source != target && max_pending);
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line        = source,
                                                   .receiver    = owner,
                                                   .companion   = target,
                                                   .kind        = kTunnelDecisionProducer,
                                                   .upstream    = upstream,
                                                   .max_pending = max_pending,
                                                   .run         = run,
                                                   .userdata    = userdata});
}

bool tunnelAfterLinkedPayload(line_t *source, line_t *destination, bool upstream, tunnel_feedback_wait_t *item,
                              TunnelFeedbackFn run, void *userdata)
{
    return tunnelAfterLinkedPayloadFor(NULL, source, destination, upstream, false, item, run, userdata);
}

bool tunnelAfterLinkedPayloadFor(tunnel_t *owner, line_t *source, line_t *destination, bool upstream, bool drain,
                                 tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata)
{
    assert(destination && (! owner || ! source->is_packet_line) && (owner || ! drain));
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line      = source,
                                                   .receiver  = owner,
                                                   .drain     = drain,
                                                   .companion = destination,
                                                   .kind      = kTunnelDecisionDelivery,
                                                   .upstream  = upstream,
                                                   .run       = run,
                                                   .userdata  = userdata});
}

bool tunnelAfterPayload(line_t *line, bool upstream, tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata)
{
    return afterFeedback(
        item,
        (tunnel_feedback_wait_t) {
            .line = line, .upstream = upstream, .kind = kTunnelDecisionDelivery, .run = run, .userdata = userdata});
}

bool tunnelDecide(tunnel_t *self, line_t *line, bool upstream, tunnel_decision_kind_t kind, bool drain,
                  tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata)
{
    assert(self && ! line->is_packet_line);
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line     = line,
                                                   .receiver = self,
                                                   .upstream = upstream,
                                                   .kind     = kind,
                                                   .drain    = drain,
                                                   .run      = run,
                                                   .userdata = userdata});
}

void dispatchRunDecision(tunnel_dispatch_t *dispatch)
{
    tunnel_feedback_wait_t *item      = list_first_entry(&dispatch->feedback_ready, tunnel_feedback_wait_t, node);
    line_t                 *line      = item->line;
    line_t                 *companion = item->companion;
    bool                    valid     = mayRun(line, item->receiver, item->drain) && tunnelDispatchHasTime(line);
    if (valid && companion != NULL && lineIsAlive(companion) && ! tunnelDispatchHasTime(companion))
    {
        // The owner needs to resolve loss after the companion's abort walk.
        list_move_tail(&item->node, &dispatch->feedback_ready);
        return;
    }
    if (valid)
    {
        line_t *pending = waitingFor(item);
        if (pending)
        {
            list_move_tail(&item->node, queueHead(&pending->feedback_waiters));
            return;
        }
    }
    TunnelFeedbackFn run      = item->run;
    void            *userdata = item->userdata;
    tunnel_t        *owner    = item->receiver;
    unlinkFeedback(item);
    if (valid)
    {
        if (owner)
            dispatchRunCallback(line, owner, run, userdata);
        else
            run(userdata);
    }
    if (companion)
        lineUnref(companion);
    lineUnref(line);
}

void dispatchCancelDecisions(tunnel_dispatch_t *dispatch)
{
    while (queueHasEntries(&dispatch->decisions))
        tunnelCancelFeedback(list_first_entry(&dispatch->decisions, tunnel_feedback_wait_t, inventory));
}

void dispatchRevokeSlot(line_slot_extra_t *extra, bool keep_drains)
{
    if (! extra)
        return;
    struct list_node *node, *next;
    list_for_each_safe(node, next, queueHead(&extra->decisions))
    {
        tunnel_feedback_wait_t *item = list_entry(node, tunnel_feedback_wait_t, owner_link);
        if (! keep_drains || ! item->drain)
            tunnelCancelFeedback(item);
    }
    if (! keep_drains)
        while (queueHasEntries(&extra->drains))
            tunnelCancelDrain(list_first_entry(&extra->drains, tunnel_drain_t, node));
}

bool tunnelRetainDrain(tunnel_t *self, line_t *line, tunnel_drain_t *token)
{
    worker_t *worker = dispatchWorker(line);
    assert(self && ! line->is_packet_line);
    if (worker->dispatch.stopping || wloopIsQuiescing(worker->loop) || ! mayRun(line, self, true) ||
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

bool tunnelRunDrain(tunnel_drain_t *token, TunnelFeedbackFn run, void *userdata)
{
    line_t *line = token->line;
    if (! line)
        return false;
    tunnel_t *owner  = token->owner;
    worker_t *worker = dispatchWorker(line);
    wloopEnterOperation();
    list_del(&token->node);
    *token           = (tunnel_drain_t) {0};
    const bool valid = ! worker->dispatch.stopping && ! wloopIsQuiescing(worker->loop) && mayRun(line, owner, true) &&
                       tunnelDispatchHasTime(line);
    if (valid)
        dispatchRunCallback(line, owner, run, userdata);
    lineUnref(line);
    wloopLeaveOperation(worker->loop);
    return valid;
}
