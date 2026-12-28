#include "local_widle_table.h"
#include "objects/node.h"
#include "tunnel_dispatch_internal.h"

static void dispatchBoundary(wloop_t *loop);
static void cancelEvents(line_t *line, tunnel_t *receiver);
static void disarmClose(line_t *line);
static void settleFinish(line_t *line, tunnel_t *owner, bool upstream, bool delivered);
static void finishSide(tunnel_t *self, line_t *line, bool upstream, bool reserved);
static void settleTransition(tunnel_t *self, line_t *line, slot_transition_t transition);
static void settleAborts(tunnel_dispatch_t *dispatch);

worker_t *dispatchWorker(const line_t *line)
{
    worker_t *worker = getCurrentWorker();
    assert(worker->loop != NULL);
    if (UNLIKELY(worker->wid != lineGetWID(line)))
    {
        LOGF(
            "Worker %u cannot dispatch a line owned by worker %u", (unsigned) worker->wid, (unsigned) lineGetWID(line));
        abortProgramNow(1);
    }
    return worker;
}

bool tunnelNeighborIsAttached(tunnel_t *self, line_t *line, bool upstream)
{
    assert(! line->is_packet_line);
    discard dispatchWorker(line);
    if (line->aborting)
        return false;
    tunnel_t *neighbor = lineNeighbor(line, self, upstream);
    return neighbor != NULL && lineTunnelIsAttached(line, neighbor);
}

/* Only creator registration and delivered Init may attach a fresh slot.
 * Retirement leaves the protocol disabled for the rest of this lifetime. */
static bool lineRegisterParticipant(line_t *line, const tunnel_t *t)
{
    assert(lineIsOnCurrentWorker(line) && line->creator != NULL && ! line->aborting);
    if (! freshSlot(line, t))
        return false;
    assert(line->participant_count < line->slot_count);
    line->slot_storage[t->chain_index] = kLineSlotActive;
    ++line->participant_count;
    return true;
}

void lineRegisterCreator(line_t *line, tunnel_t *owner)
{
    discard dispatchWorker(line);
    if (UNLIKELY(owner == NULL || line->is_packet_line || line->creator != NULL || line->lifetime_holds != 1 ||
                 lineHasParticipants(line)))
    {
        LOGF("Normal creator registration requires an unused allocation with its initial hold");
        abortProgramNow(1);
    }

    /* Different chains can assign the same index to unrelated tunnels.
     * Establish ownership before using that index to access the line. */
    const tunnel_chain_t *chain = owner->chain;
    if (UNLIKELY(chain == NULL || ! chain->finalized || line->pools != chain->line_pools ||
                 owner->chain_index >= line->slot_count || chain->tunnels.tuns[owner->chain_index] != owner))
    {
        LOGF("Normal creator does not belong to this line's finalized chain");
        abortProgramNow(1);
    }

    /* Transfer the allocation hold to the creator without a gap in
     * logical life or any change to the physical reference count. */
    line->creator = owner;
    if (UNLIKELY(! lineRegisterParticipant(line, owner)))
    {
        LOGF("Normal creator registration requires a fresh slot");
        abortProgramNow(1);
    }
    --line->lifetime_holds;
}

static void enterLine(line_t *line)
{
    if (UNLIKELY(line->lifetime_holds == UINT16_MAX))
    {
        LOGF("Line lifetime hold count overflow");
        abortProgramNow(1);
    }
    ++line->lifetime_holds;
}

static void leaveLine(line_t *line)
{
    if (UNLIKELY(line->lifetime_holds == 0 || (line->is_packet_line && line->lifetime_holds == 1)))
    {
        LOGF("Missing temporary line lifetime hold on dispatch exit");
        abortProgramNow(1);
    }
    if (--line->lifetime_holds != 0)
        return;
    if (lineHasParticipants(line))
        return;

    /* Keep a logical hold during cancellation. A grant can own a reference
     * independent of its original sender, even after both slots retire. */
    ++line->lifetime_holds;
    tunnel_t *fresh = line->pending_init;
    cancelEvents(line, NULL);
    if (fresh)
        releaseSlotExtra(line, fresh);
    disarmClose(line);
    settleFinish(line, NULL, true, false);
    settleFinish(line, NULL, false, false);
    dispatchReleaseBindings(line);
    releaseRoute(line);
    --line->lifetime_holds;
    dispatchWakeProgress(line);
    lineUnref(line);
}

static const tunnel_dispatch_frame_t *activeFrame(const tunnel_dispatch_t *dispatch, const line_t *line,
                                                  const tunnel_t *target)
{
    const tunnel_dispatch_frame_t *frame = dispatch->active;
    if (frame == NULL || frame->line != line)
        return NULL;
    while (frame != NULL && frame->target != target)
        frame = frame->parent;
    return frame;
}

static tunnel_dispatch_frame_t *currentFrame(tunnel_t *self, line_t *line)
{
    tunnel_dispatch_frame_t *frame = dispatchWorker(line)->dispatch.active;
    return frame != NULL && frame->line == line && frame->target == self && ! frame->cleaning && ! line->is_packet_line
               ? frame
               : NULL;
}

uint64_t tunnelPayloadTimeMS(tunnel_t *self, line_t *line)
{
    const tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    return frame && frame->kind == kTunnelFlowPayload ? frame->delivery_ms
                                                      : wloopNowMonotonicMS(getCurrentWorker()->loop);
}

void dispatchInputTime(input_t *view, uint64_t time_us)
{
    tunnel_dispatch_frame_t *frame = getCurrentWorker()->dispatch.active;
    assert(frame && frame->line == view->line && frame->target == view->self);
    frame->time_us[view->upstream] = time_us;
    frame->timed[view->upstream]   = true;
}

bool tunnelInputHasItem(tunnel_t *self, line_t *line, bool up)
{
    const tunnel_dispatch_frame_t *frame = activeFrame(&dispatchWorker(line)->dispatch, line, self);
    if (frame && frame->opened[up])
        return inputHasItem(&frame->views[up]);
    const tunnel_input_t *input = slotInput(line, self, up);
    return input && input->delivered.first;
}

size_t tunnelInputBytes(tunnel_t *self, line_t *line, bool up)
{
    const tunnel_dispatch_frame_t *frame = activeFrame(&dispatchWorker(line)->dispatch, line, self);
    if (frame && frame->opened[up])
        return dispatchInputBytes(&frame->views[up]);
    const tunnel_input_t *input = slotInput(line, self, up);
    return input ? input->delivered.bytes : 0;
}

/* Partial frames are charged but cannot drain by themselves. Count
 * blocked work and timed writers at rest, never the transient scratch
 * space used while servicing the cursor. */
static void accountDrainable(line_t *line, bool up, const tunnel_input_t *input, bool add)
{
    if (! input || (! input->drainable && ! (input->gates & kInputCallback)) || ! input->delivered.first)
        return;
    buffer_budget_cost_t *cost = &line->directions[up].drainable;
    if (add)
    {
        cost->bytes += input->delivered.bytes;
        cost->charge += input->delivered.charge;
    }
    else
    {
        assert(cost->bytes >= input->delivered.bytes && cost->charge >= input->delivered.charge);
        cost->bytes -= input->delivered.bytes;
        cost->charge -= input->delivered.charge;
    }
}

void tunnelSetInputDrainable(tunnel_t *self, line_t *line, bool up, bool drainable)
{
    discard dispatchWorker(line);
    assert(! line->is_packet_line && lineTunnelIsAttached(line, self));
    tunnel_input_t *input = slotInput(line, self, up);
    if (! input)
    {
        if (! drainable)
            return;
        input = &ensureSlotExtra(line, self)->input[up];
    }
    if (input->drainable == drainable)
        return;
    accountDrainable(line, up, input, false);
    input->drainable = drainable;
    accountDrainable(line, up, input, true);
    dispatchUpdateProducerLimits(line, up);
    dispatchWakeProgress(line);
}

static input_t *openInput(tunnel_dispatch_frame_t *frame, bool up, sbuf_t *buf, bool charged)
{
    line_t   *line = frame->line;
    tunnel_t *t    = frame->target;
    assert(! frame->opened[up]);
    if (! line->is_packet_line)
        accountDrainable(line, up, slotInput(line, t, up), false);
    input_t *view = &frame->views[up];
    dispatchInputOpen(view, t, line, up, lineInputIsStream(line, t, up), buf, frame->time_us[up], charged);
    frame->opened[up] = true;
    return view;
}

input_t *tunnelInput(tunnel_t *self, line_t *line, bool up)
{
    tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    assert(frame && lineTunnelIsAttached(line, self) && ! frame->transparent);
    return frame->opened[up] ? &frame->views[up] : openInput(frame, up, NULL, false);
}

static void closeInputs(tunnel_dispatch_frame_t *frame)
{
    line_t   *line = frame->line;
    tunnel_t *t    = frame->target;
    for (unsigned up = 0; up < 2; ++up)
    {
        if (! frame->opened[up])
            continue;
        const tunnel_input_t *input = line->is_packet_line ? NULL : slotInput(line, t, up);
        const bool            keep  = ! line->is_packet_line && ! line->aborting && lineTunnelIsAttached(line, t) &&
                          ! tunnelIsTransparentForLine(t, line) && (! input || ! input->discard_payloads);
        dispatchInputClose(&frame->views[up], keep);
        frame->opened[up] = false;
        if (line->is_packet_line)
            continue;
        accountDrainable(line, up, slotInput(line, t, up), true);
        dispatchUpdateProducerLimits(line, up);
        dispatchSchedule(getCurrentWorker(), line);
        dispatchWakeProgress(line);
        dispatchNotify(line, up);
    }
}

static void clearInput(line_t *line, bool up, tunnel_input_t *input)
{
    if (! input->delivered.first)
        return;
    accountDrainable(line, up, input, false);
    dispatchInputClear(line, up, &input->delivered);
    dispatchUpdateProducerLimits(line, up);
    dispatchSchedule(getCurrentWorker(), line);
    dispatchNotify(line, up);
}

static tunnel_t *resolveTarget(tunnel_t *start, const line_t *line, bool upstream)
{
    if (line->is_packet_line)
        while (! tunnelIsEnabledForLine(start, line))
            start = upstream ? start->next : start->prev;
    return start;
}

static void discardPayload(line_t *line, sbuf_t *payload)
{
    if (payload != NULL)
        lineReuseBuffer(line, payload);
}

/* Only normal-line events that can follow Init. The callback still gets
 * the real tunnel so its outgoing edge and dispatch identity stay intact. */
static const tunnel_t transparentHandlers = {
    .fnEstD     = tunnelDefaultDownstreamEst,
    .fnFinishU  = tunnelDefaultUpstreamFinish,
    .fnFinishD  = tunnelDefaultDownstreamFinish,
    .fnPayloadU = tunnelDefaultUpstreamPayload,
    .fnPayloadD = tunnelDefaultDownstreamPayload,
};

/* One entry for fresh deliveries and protected continuations. Only the
 * former passes admission and settles a delivery obligation. */
static void invokePayload(tunnel_dispatch_frame_t *frame, sbuf_t *buf, bool charged)
{
    tunnel_t       *t        = frame->target;
    line_t         *line     = frame->line;
    const bool      up       = frame->upstream;
    const tunnel_t *handlers = frame->transparent ? &transparentHandlers : t;
    input_t        *view     = openInput(frame, up, buf, charged);
    if (inputHasItem(view))
    {
        frame->time_us[up] = inputTimeUS(view);
        frame->timed[up]   = true;
    }
    const input_result_t result = (up ? handlers->fnPayloadU : handlers->fnPayloadD)(t, line, view);
    if (line->is_packet_line)
    {
        if (UNLIKELY(result != kInputReady || inputHasItem(view)))
        {
            LOGF("A packet receiver must settle its packet and return Ready");
            abortProgramNow(1);
        }
        return;
    }
    if (line->aborting || ! lineTunnelIsAttached(line, t) || tunnelIsTransparentForLine(t, line))
        return;
    if (UNLIKELY(inputHasItem(view) && lineInputIsDatagram(line, t, up)))
    {
        LOGF("A datagram receiver must settle the whole record");
        abortProgramNow(1);
    }
    if (! lineCanStartWork(line, t))
        return;
    dispatchApplyInputResult(t, line, up, result);
    if (frame->yield_input && result == kInputBlocked)
        tunnelResumeInput(t, line, up);
}

void dispatchResumeInput(tunnel_dispatch_frame_t *frame, bool up)
{
    assert(frame->callback && ! frame->line->is_packet_line);
    frame->callback    = false;
    frame->kind        = kTunnelFlowPayload;
    frame->delivery_ms = wloopNowMonotonicMS(getCurrentWorker()->loop);
    frame->upstream    = up;
    invokePayload(frame, NULL, false);
}

/* Only this delivery point reads registered flow callbacks. */
static void invokeFlow(tunnel_dispatch_frame_t *frame, sbuf_t *buf)
{
    tunnel_t       *t        = frame->target;
    line_t         *l        = frame->line;
    const tunnel_t *handlers = frame->transparent ? &transparentHandlers : t;
    const bool      upstream = frame->upstream;
    switch (frame->kind)
    {
    case kTunnelFlowInit:
        (upstream ? t->fnInitU : t->fnInitD)(t, l);
        return;
    case kTunnelFlowEst:
        (upstream ? handlers->fnEstU : handlers->fnEstD)(t, l);
        return;
    case kTunnelFlowFinish:
        if (! frame->transparent)
            (upstream ? handlers->fnFinishU : handlers->fnFinishD)(t, l);
        return;
    case kTunnelFlowPayload:
        invokePayload(frame, buf, false);
        return;
    case kTunnelPacketPause:
        (upstream ? handlers->fnPacketPauseU : handlers->fnPacketPauseD)(t, l);
        return;
    case kTunnelPacketResume:
        (upstream ? handlers->fnPacketResumeU : handlers->fnPacketResumeD)(t, l);
        return;
    }
    LOGF("Unrecognized flow event");
    abortProgramNow(1);
}

static bool awaitsInit(const line_t *line, tunnel_t *target)
{
    if (line->pending_init != target || ! freshSlot(line, target))
        return false;
    tunnel_t *prev = lineNeighbor(line, target, false);
    return prev != NULL && lineTunnelIsAttached(line, prev);
}

/* Packet submissions from outside this traversal have no sender frame.
 * Use the receiving edge and include consecutive bypassed transforms. */
static bool isPacketRelayOutput(const tunnel_dispatch_entry_t *entry, const tunnel_t *relay)
{
    const tunnel_t *from = entry->sender;
    if (from == NULL)
        from = entry->upstream ? entry->start->prev : entry->start->next;
    if (from == relay)
        return true;
    for (const tunnel_t *t = entry->upstream ? relay->next : relay->prev;
         t != NULL && ! tunnelIsEnabledForLine(t, entry->line);
         t = entry->upstream ? t->next : t->prev)
        if (from == t)
            return true;
    return false;
}

/* Keep a bypassed transform's input behind its output. Wait for its last
 * frame to finish forwarding before moving the queued input to the new hop. */
static void mergePacketBypass(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *relay)
{
    assert(line->is_packet_line && ! tunnelIsEnabledForLine(relay, line));
    line_slot_extra_t *extra = slotExtra(line, relay);
    if (extra == NULL || activeFrame(dispatch, line, relay) != NULL)
        return;
    for (unsigned up = 0; up < 2; ++up)
    {
        if (extra->input[up].pending == 0)
            continue;
        struct list_node *node, *prev, *output = NULL;
        list_for_each_prev_safe(node, prev, &line->events)
        {
            tunnel_dispatch_entry_t *it = list_entry(node, tunnel_dispatch_entry_t, order);
            if (it->line != line || it->upstream != up)
                continue;
            if (it->start != relay)
            {
                if (output == NULL && isPacketRelayOutput(it, relay))
                    output = node;
                continue;
            }
            if (output != NULL)
                list_move(node, output);
            do
                it->start = up ? it->start->next : it->start->prev;
            while (! tunnelIsEnabledForLine(it->start, line) && ! activeFrame(dispatch, line, it->start));
            ++ensureSlotExtra(line, it->start)->input[up].pending;
            if (--extra->input[up].pending == 0)
                break;
        }
        assert(extra->input[up].pending == 0);
    }
    dispatchRevokeSlot(line, extra, kRevokeAll);
    releaseSlotExtra(line, relay);
}

void tunnelBypassLine(tunnel_t *t, line_t *line)
{
    worker_t *worker = dispatchWorker(line);
    if (UNLIKELY(! line->is_packet_line))
    {
        LOGF("Only a worker packet line can bypass a tunnel");
        abortProgramNow(1);
    }
    assert(t != NULL && lineIsAlive(line) && t->prev != NULL && t->next != NULL);
    debugAssertZeroBuf(lineGetState(line, t), t->lstate_size);
    line->slot_storage[t->chain_index] = kLineSlotRetired;
    mergePacketBypass(&worker->dispatch, line, t);
}

void dispatchRequestBoundary(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    if (! dispatch->driving && (! dispatch->stopping || dispatch->draining))
        worker->loop->on_boundary = dispatchBoundary;
}

/* A repeated submission must preserve the line's place in the FIFO. */
static void setDispatchQueue(line_t *line, struct list_head *queue)
{
    if (line->dispatch_queue == queue)
        return;
    dispatchUnlink(&line->dispatch_link);
    line->dispatch_queue = queue;
    if (queue)
        list_add_tail(&line->dispatch_link, queueHead(queue));
}

void dispatchSchedule(worker_t *worker, line_t *line)
{
    // The current turn rotates on return. Only Abort can take the link
    // sooner, even if cancellation changes the runnable count again.
    if (line->servicing || line->aborting)
        return;

    tunnel_dispatch_t *dispatch = &worker->dispatch;
    if (line->runnable_event_count)
    {
        setDispatchQueue(line, &dispatch->runnable);
        if (! wloopDeferPending(&dispatch->wake))
            dispatchRequestBoundary(worker);
    }
    else
        setDispatchQueue(line,
                         line->backlog_count || line->blocked_inputs || line->directions[0].data.charge ||
                                 line->directions[1].data.charge
                             ? &dispatch->parked
                             : NULL);
}

static void disarmClose(line_t *line)
{
    local_idle_item_t *item = line->close_item;
    if (! item)
        return;
    line->close_item        = NULL;
    line->close_deadline_ms = 0;
    if (UNLIKELY(! localidletableRemoveIdleItem(item->table, item)))
    {
        LOGF("Dispatch lost a live closing deadline");
        abortProgramNow(1);
    }
    lineUnref(line);
}

void dispatchAbort(line_t *line)
{
    if (line->aborting || ! lineIsAlive(line))
        return;
    assert(! line->is_packet_line && line->creator);
    worker_t *worker = dispatchWorker(line);
    lineRef(line);
    line->aborting = true;
    disarmClose(line);
    setDispatchQueue(line, &worker->dispatch.aborts);
    dispatchRequestBoundary(worker);
}

/* A Stop hook can walk its owned lines until empty in one operation.
 * Its own close has to consume the item before that loop advances. */
static void settleStopAborts(tunnel_dispatch_t *dispatch)
{
    if (dispatch->draining && ! dispatch->active && ! dispatch->driving)
        settleAborts(dispatch);
}

void tunnelFailLine(tunnel_t *self, line_t *line)
{
    worker_t *worker = dispatchWorker(line);
    if (UNLIKELY(line->is_packet_line || ! line->creator || self->chain != line->creator->chain))
    {
        LOGF("Only a participant on a managed normal line can request Abort");
        abortProgramNow(1);
    }
    wloopEnterOperation();
    dispatchAbort(line);
    settleStopAborts(&worker->dispatch);
    wloopLeaveOperation(worker->loop);
}

static void closeExpired(local_idle_item_t *item)
{
    line_t *line = item->userdata;
    assert(line->close_item == item);
    // Expiry owns the item. During table drain it is already detached.
    line->close_item        = NULL;
    line->close_deadline_ms = 0;
    dispatchAbort(line);
    lineUnref(line);
}

static bool deadlineReached(const line_t *line)
{
    return line->close_item && getHRTimeUs() / 1000U >= line->close_deadline_ms;
}

bool tunnelDispatchHasTime(line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    if (deadlineReached(line))
        dispatchAbort(line);
    return ! line->aborting;
}

bool tunnelDispatchAdmitCallback(line_t *line, tunnel_t *owner)
{
    if (! lineCanStartWork(line, owner))
        return false;
    if (line->creator == NULL)
        return true;
    worker_t *worker = dispatchWorker(line);
    return ! worker->dispatch.stopping && ! wloopIsQuiescing(worker->loop) && tunnelDispatchHasTime(line);
}

static bool beginClose(line_t *line)
{
    worker_t          *worker   = dispatchWorker(line);
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    if (line->aborting)
        return false;
    if (dispatch->stopping || wloopIsQuiescing(worker->loop))
    {
        dispatchAbort(line);
        return false;
    }
    if (line->close_item)
        return tunnelDispatchHasTime(line);
    assert(GSTATE.line_close_timeout_ms > 0);
    if (! dispatch->closing)
        dispatch->closing = localIdleTableTryCreate(worker->loop);
    if (dispatch->closing)
    {
        wloopUpdateTime(worker->loop);
        line->close_item = localidletableCreateItem(
            dispatch->closing, (hash_t) (uintptr_t) line, line, closeExpired, GSTATE.line_close_timeout_ms);
    }
    if (! line->close_item)
    {
        dispatchAbort(line);
        return false;
    }
    lineRef(line);
    line->close_deadline_ms = line->close_item->expire_at_ms;
    return true;
}

bool tunnelStartCloseDeadline(tunnel_t *self, line_t *line)
{
    assert(! line->is_packet_line && line->creator);
    return lineCanStartWork(line, self) && beginClose(line);
}

static bool outputOpen(tunnel_t *self, line_t *line, bool upstream, bool enforce_deadline)
{
    tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    assert(! line->is_packet_line);
    if (! lineIsAlive(line) || dispatch->stopping || line->aborting)
        return false;
    if (deadlineReached(line))
    {
        if (enforce_deadline)
            dispatchAbort(line);
        return false;
    }
    if (! lineTunnelIsAttached(line, self))
        return false;
    const line_slot_extra_t *extra = slotExtra(line, self);
    if (extra && (extra->input[! upstream].sealed || extra->cleaning))
        return false;
    tunnel_t *target = lineNeighbor(line, self, upstream);
    if (! target || (! lineTunnelIsAttached(line, target) && ! awaitsInit(line, target)))
        return false;
    const tunnel_input_t *input = slotInput(line, target, upstream);
    return ! input || ! input->sealed;
}

bool tunnelCanSend(tunnel_t *self, line_t *line, bool upstream)
{
    return outputOpen(self, line, upstream, true);
}

bool tunnelOutputOpen(tunnel_t *self, line_t *line, bool upstream)
{
    return outputOpen(self, line, upstream, false);
}

bool tunnelOutputSealed(tunnel_t *self, line_t *line, bool upstream)
{
    assert(! line->is_packet_line);
    discard dispatchWorker(line);
    // Both endpoints remember the seal, even after the neighbor retires.
    const tunnel_input_t *input = slotInput(line, self, ! upstream);
    return input && input->sealed;
}

bool tunnelStreamReaderGone(tunnel_t *self, line_t *line, bool upstream)
{
    // Only a closing line can have a sealed edge. A protocol beyond a
    // relay may still need the bytes, for example to decode a credit grant.
    while (! tunnelOutputSealed(self, line, upstream))
    {
        if (! line->close_item)
            return false;
        self = lineNeighbor(line, self, upstream);
        if (! self || ! lineTunnelIsAttached(line, self))
            return false;
        if (! tunnelIsTransparentForLine(self, line) && (! self->node || ! (self->node->flags & kNodeFlagStreamRelay)))
            return false;
    }
    return true;
}

bool tunnelFinishDelivery(tunnel_t *self, line_t *line, bool upstream, void (*done)(void *context, bool delivered),
                          void *context)
{
    assert(done);
    line_direction_t *dir = &line->directions[upstream];
    if (dir->finish_settle || ! tunnelCanSend(self, line, upstream))
        return false;
    dir->finish_owner   = self;
    dir->finish_settle  = done;
    dir->finish_context = context;
    return true;
}

/* Only whole-line cancellation can settle another hop's observation. */
static void settleFinish(line_t *line, tunnel_t *owner, bool upstream, bool delivered)
{
    line_direction_t *dir = &line->directions[upstream];
    if (dir->finish_settle && (! owner || dir->finish_owner == owner))
    {
        void (*done)(void *, bool) = dir->finish_settle;
        void *ctx                  = dir->finish_context;
        dir->finish_settle         = NULL;
        dir->finish_owner          = NULL;
        dir->finish_context        = NULL;
        done(ctx, delivered && ! line->aborting);
    }
}

uint64_t tunnelFinishTimeMS(tunnel_t *self, line_t *line)
{
    discard            dispatchWorker(line);
    line_slot_extra_t *extra = slotExtra(line, self);
    assert(extra && extra->finish != kSlotFinishNone);
    return extra->finish_time_ms;
}

static const tunnel_payload_admission_t *admissionFor(tunnel_t *t, bool upstream)
{
    return upstream ? t->payloadAdmissionU : t->payloadAdmissionD;
}

static void settleEvent(tunnel_dispatch_entry_t *entry, bool delivered)
{
    line_t *line = entry->line;
    if (! delivered)
    {
        discardPayload(line, entry->payload);
        // A retiring receiver can discard a parked Finish while another
        // leg keeps the line alive. Abort settles both directions itself.
        if (entry->kind == kTunnelFlowFinish && entry->sender && ! line->is_packet_line && ! line->aborting)
            settleFinish(line, entry->sender, entry->upstream, false);
    }
    if (entry->delivery.settle)
        entry->delivery.settle(entry->delivery.context, delivered);
    if (! line->is_packet_line)
        dispatchNotify(line, entry->upstream);
    if (entry->release_line)
        lineUnref(line);
}

/* Once admission succeeds, only the submission and its settlement need
 * to survive the call. Free the delivery record before spending its space. */
static void dequeueEvent(tunnel_dispatch_entry_t *event, tunnel_dispatch_entry_t *queued, bool transfer)
{
    dispatchUnlinkEvent(queued, transfer);
    event->release_line = queued->release_line;
    memoryFree(queued);
}

/* Unlink the entire selected set before calling out. Cancellation can
 * detach another association or submit work on a different line. */
static void cancelMatching(line_t *line, tunnel_t *receiver, int direction)
{
    if (! line->backlog_count)
        return;
    // Visit the whole order only for whole-line teardown. In particular,
    // retiring a later slot must not walk another input's parked prefix.
    struct list_head *pending = &line->events;
    if (receiver)
    {
        line_slot_extra_t *extra = slotExtra(line, receiver);
        if (! extra)
            return;
        pending = &extra->pending;
        if (direction >= 0)
            pending = &extra->input[direction].queued;
        if (! queueHasEntries(pending))
            return;
    }
    LIST_HEAD(removed);
    struct list_node *node, *next;
    list_for_each_safe(node, next, pending)
    {
        tunnel_dispatch_entry_t *entry = ! receiver      ? list_entry(node, tunnel_dispatch_entry_t, order)
                                         : direction < 0 ? list_entry(node, tunnel_dispatch_entry_t, slot)
                                                         : list_entry(node, tunnel_dispatch_entry_t, channel);
        assert(! receiver || entry->start == receiver);
        if (direction >= 0 && (entry->upstream != direction || ! entry->payload))
            continue;
        dispatchUnlinkEvent(entry, false);
        list_add_tail(&entry->order, &removed);
    }
    while (! list_empty(&removed))
    {
        tunnel_dispatch_entry_t *entry = list_first_entry(&removed, tunnel_dispatch_entry_t, order);
        list_del(&entry->order);
        if (entry->capacity_wait)
        {
            const tunnel_payload_admission_t *admission = admissionFor(entry->start, entry->upstream);
            if (admission->cancel)
                admission->cancel(entry->start, line);
        }
        settleEvent(entry, false);
        memoryFree(entry);
    }
    dispatchWakeProgress(line);
}

static void cancelEvents(line_t *line, tunnel_t *receiver)
{
    cancelMatching(line, receiver, -1);
}

void dispatchScheduleAction(line_t *line, line_slot_extra_t *extra)
{
    if (! extra->action.next)
    {
        list_add_tail(&extra->action, queueHead(&line->actions));
        ++line->runnable_event_count;
        dispatchSchedule(getCurrentWorker(), line);
    }
}

static void removeAction(line_t *line, line_slot_extra_t *extra)
{
    if (extra->action.next)
    {
        dispatchUnlink(&extra->action);
        --line->runnable_event_count;
        dispatchSchedule(getCurrentWorker(), line);
    }
}

void tunnelDiscardInput(tunnel_t *self, line_t *line, bool upstream)
{
    worker_t *worker = dispatchWorker(line);
    assert(! line->is_packet_line);
    if (! lineTunnelIsAttached(line, self) || line->aborting)
        return;
    line_slot_extra_t *extra = slotExtra(line, self);
    if ((! extra || (! extra->input[upstream].payloads && ! (extra->input[upstream].gates & kInputCallback))) &&
        ! tunnelInputHasItem(self, line, upstream))
        return;
    // The first inline delivery may still live entirely in its callback.
    // Keep that borrowed view valid through return, then skip retention.
    if (! extra)
        extra = ensureSlotExtra(line, self);
    extra->input[upstream].discard_payloads = true;
    dispatchScheduleAction(line, extra);
    wloopRequestBoundary(worker->loop);
}

/* Both endpoints forget pressure from the closed edge immediately.
 * Accepted payloads and their local gates still precede Finish. */
static void sealInput(line_t *line, tunnel_t *t, bool upstream, bool surviving)
{
    line_slot_extra_t *extra = ensureSlotExtra(line, t);
    tunnel_input_t    *input = &extra->input[upstream];
    input->sealed            = true;
    dispatchFlowSealed(line, extra, upstream);
    if (surviving && extra->input[! upstream].sealed)
    {
        extra->cancel_drain = true;
        // Cleanup can wait behind a full quantum. Cancel drains now,
        // keeping ordinary work only while earlier input is still active.
        dispatchRevokeSlot(line, extra, lineCanStartWork(line, t) ? kRevokeDrains : kRevokeAll);
        dispatchScheduleAction(line, extra);
    }
    dispatchNotify(line, ! upstream);
    dispatchWakeProgress(line);
}

static bool sealEdge(line_t *line, tunnel_t *self, bool upstream, bool retaining)
{
    tunnel_t *peer = lineNeighbor(line, self, upstream);
    if (! peer || (! lineTunnelIsAttached(line, peer) && ! awaitsInit(line, peer)))
        return false;
    const tunnel_input_t *input = slotInput(line, self, ! upstream);
    if (input && input->sealed)
        return false;
    sealInput(line, self, ! upstream, retaining);
    sealInput(line, peer, upstream, true);
    return true;
}

void tunnelWakePayload(tunnel_t *self, line_t *line, bool upstream)
{
    worker_t *worker = dispatchWorker(line);
    assert(! line->is_packet_line);
    tunnel_input_t *input = slotInput(line, self, upstream);
    if (! line->aborting && input && input->capacity)
    {
        wloopEnterOperation();
        input->capacity = false;
        dispatchUpdateInput(line, self, upstream);
        wloopLeaveOperation(worker->loop);
    }
}

/* Revoke entry before releasing any callbacks' owner storage. A cleared
 * transparent relay still has its selected edges and received pressure. */
static void retireSlot(tunnel_t *t, line_t *line, bool transparent)
{
    tunnel_dispatch_t *dispatch = &getCurrentWorker()->dispatch;
    line_slot_extra_t *extra    = ensureSlotExtra(line, t);
    assert(lineTunnelIsAttached(line, t) && ! extra->cleaning);
    const bool owed                    = ! tunnelIsTransparentForLine(t, line);
    line->slot_storage[t->chain_index] = kLineSlotRetiring;
    extra->cleaning                    = true;
    tunnel_dispatch_frame_t frame      = {.parent = dispatch->active, .target = t, .line = line, .cleaning = true};
    dispatch->active                   = &frame;
    dispatchRevokeSlot(line, extra, kRevokeAll);
    if (! transparent)
    {
        removeAction(line, extra);
        cancelEvents(line, t);
        // A canceled drain cannot forward the Finish it received. A sender's
        // queued Finish can still reach its next hop after the sender retires.
        if (extra->cancel_drain && extra->observed_finish && ! line->aborting)
            settleFinish(line, t, extra->finish_upstream, false);
    }
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_input_t *input = &extra->input[up];
        clearInput(line, up, input);
        if (transparent && input->payloads)
        {
            tunnel_dispatch_entry_t *head = list_first_entry(&input->queued, tunnel_dispatch_entry_t, channel);
            // A capacity wake makes the head eligible, but the writer's
            // selected turn remains owned until entry or cancellation.
            if (head->capacity_wait)
            {
                const tunnel_payload_admission_t *admission = admissionFor(t, up);
                head->capacity_wait = input->capacity = false;
                if (admission->cancel)
                    admission->cancel(t, line);
            }
        }
        if (input->gates)
            dispatchSetInputGate(line, t, up, kInputAllGates, false);
        else if (transparent)
            dispatchUpdateInput(line, t, up);
    }
    dispatchFlowRetire(line, extra, transparent);
    if (owed && t->onLineCleanup)
        t->onLineCleanup(t, line, line->aborting ? kLineCleanupAbort : kLineCleanupNormal);
    debugAssertZeroBuf(lineGetState(line, t), t->lstate_size);
    dispatch->active                   = frame.parent;
    extra->cleaning                    = false;
    line->slot_storage[t->chain_index] = transparent ? kLineSlotTransparent : kLineSlotRetired;
    if (! transparent)
    {
        assert(line->participant_count);
        --line->participant_count;
        releaseSlotExtra(line, t);
    }
    dispatchWakeProgress(line);
}

/* Abort needs no delivery capacity or event allowance. Detach first so
 * cleanup can request further Aborts without disturbing the current turn. */
static void settleAborts(tunnel_dispatch_t *dispatch)
{
    assert(! dispatch->active);
    while (queueHasEntries(&dispatch->aborts))
    {
        line_t *line = list_first_entry(&dispatch->aborts, line_t, dispatch_link);
        assert(line->aborting && line->dispatch_queue == &dispatch->aborts);
        setDispatchQueue(line, NULL);
        if (lineIsAlive(line))
        {
            enterLine(line);
            tunnel_t               *owner = line->creator;
            tunnel_dispatch_frame_t frame = {.line = line, .target = owner, .cleaning = true};
            dispatch->active              = &frame;
            tunnel_t *fresh               = line->pending_init;
            cancelEvents(line, NULL);
            if (fresh)
                releaseSlotExtra(line, fresh);
            settleFinish(line, NULL, true, false);
            settleFinish(line, NULL, false, false);
            for (tunnel_t *t = lineNeighbor(line, owner, true); t && ! freshSlot(line, t);
                 t           = lineNeighbor(line, t, true))
                if (lineTunnelIsAttached(line, t))
                    retireSlot(t, line, false);
            if (lineTunnelIsAttached(line, owner))
                retireSlot(owner, line, false);
            dispatch->active = NULL;
            leaveLine(line);
        }
        lineUnref(line);
    }
}

static void settleTransition(tunnel_t *self, line_t *line, slot_transition_t transition)
{
    if (! lineTunnelIsAttached(line, self) || ! tunnelDispatchHasTime(line))
        return;
    if (transition == kTransitionTransparent)
    {
        if (tunnelInputHasItem(self, line, false) || tunnelInputHasItem(self, line, true))
        {
            // The default relay cannot recover a parser's already delivered suffix.
            dispatchAbort(line);
            return;
        }
        retireSlot(self, line, true);
        if (! slotExtra(line, self)->close || line->aborting)
            return;
        // A terminal resource callback won during transparent cleanup.
        if (! beginClose(line))
            return;
    }
    const bool up   = sealEdge(line, self, true, false);
    const bool down = sealEdge(line, self, false, false);
    retireSlot(self, line, false);
    if (up)
        finishSide(self, line, true, true);
    if (down)
        finishSide(self, line, false, true);
}

static void requestTransition(tunnel_t *self, line_t *line, slot_transition_t request)
{
    worker_t                *worker   = dispatchWorker(line);
    tunnel_dispatch_t       *dispatch = &worker->dispatch;
    tunnel_dispatch_frame_t *active   = dispatch->active;
    if (UNLIKELY(line->is_packet_line || ! line->creator || (active && active->target != self && ! active->cleaning)))
    {
        LOGF("A tunnel can retire only its own slot on a managed normal line");
        abortProgramNow(1);
    }
    if (! lineTunnelIsAttached(line, self) || ! tunnelIsEnabledForLine(self, line) || line->aborting)
        return;
    line_slot_extra_t *extra = ensureSlotExtra(line, self);
    if (extra->cleaning)
    {
        if (request == kTransitionClose)
            extra->close = true;
        return;
    }
    if (UNLIKELY(request == kTransitionTransparent &&
                 (self == line->creator || ! self->next || lineNeighbor(line, self, true) != self->next ||
                  ! lineNeighbor(line, self, false))))
    {
        LOGF("Only a middle relay can become transparent");
        abortProgramNow(1);
    }
    if (UNLIKELY(extra->finish == kSlotFinishActive && ! tunnelFinishIsDeferred(self, line)))
    {
        LOGF("A received Finish retires its own slot on return");
        abortProgramNow(1);
    }
    if (extra->finish != kSlotFinishNone || extra->local_eof)
        return;
    wloopEnterOperation();
    enterLine(line);
    if (request == kTransitionTransparent || beginClose(line))
    {
        line->slot_storage[self->chain_index] = kLineSlotRetiring;
        if (extra->transition)
        {
            if (request > extra->transition->transition)
                extra->transition->transition = request;
        }
        else if ((active && active->line != line) || (extra->init_held && request == kTransitionClose))
        {
            dispatchRevokeSlot(line, extra, kRevokeOrdinary);
            const tunnel_dispatch_entry_t event = {.line       = line,
                                                   .start      = self,
                                                   .transition = request,
                                                   .upstream =
                                                       self == line->creator || lineNeighbor(line, self, true) != NULL};
            dispatchEnqueue(&event);
        }
        else
            settleTransition(self, line, request);
    }
    leaveLine(line);
    settleStopAborts(dispatch);
    wloopLeaveOperation(worker->loop);
}

void tunnelCloseFrom(tunnel_t *self, line_t *line)
{
    requestTransition(self, line, kTransitionClose);
}

void tunnelMakeTransparent(tunnel_t *self, line_t *line)
{
    requestTransition(self, line, kTransitionTransparent);
}

static tunnel_payload_result_t submitFlow(tunnel_dispatch_entry_t *event, bool *admitted);

static void finishSide(tunnel_t *self, line_t *line, bool upstream, bool reserved)
{
    if (! tunnelDispatchHasTime(line))
        return;
    tunnel_t *peer = lineNeighbor(line, self, upstream);
    if (! peer || (! lineTunnelIsAttached(line, peer) && (! reserved || ! awaitsInit(line, peer))) ||
        (! reserved && ! sealEdge(line, self, upstream, false)))
    {
        settleFinish(line, self, upstream, false);
        return;
    }
    const line_slot_extra_t *extra = slotExtra(line, peer);
    if (extra && (extra->finish != kSlotFinishNone || extra->local_eof || extra->input[upstream].finish))
    {
        settleFinish(line, self, upstream, false);
        return;
    }
    tunnel_dispatch_entry_t event = {.line     = line,
                                     .start    = peer,
                                     .sender   = self,
                                     .kind     = kTunnelFlowFinish,
                                     .upstream = upstream,
                                     .time_us  = getHRTimeUs()};
    if (submitFlow(&event, NULL) == kTunnelPayloadRefused)
        settleFinish(line, self, upstream, false);
}

void tunnelDeferFinish(tunnel_t *self, line_t *line)
{
    tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    assert(frame && frame->finishing && ! frame->deferred);
    if (! line->aborting)
    {
        frame->deferred                       = true;
        line->slot_storage[self->chain_index] = kLineSlotDeferred;
    }
}

/* Only the Init that reserved this predecessor delays completion. An
 * independent Init behind a runnable Finish has no such reservation.
 * The successor orders its own Payloads before its incoming Finish. */
static bool completionReady(const line_slot_extra_t *extra)
{
    return extra->finish == kSlotFinishCompleting && ! extra->init_held;
}

static void requestCompletion(line_t *line, line_slot_extra_t *extra, tunnel_dispatch_frame_t *frame)
{
    assert(extra->finish == kSlotFinishActive);
    extra->finish = kSlotFinishCompleting;
    if (! tunnelIsTransparentForLine(extra->target, line))
        line->slot_storage[extra->target->chain_index] = kLineSlotRetiring;
    dispatchRevokeSlot(line, extra, kRevokeAll);

    if (! completionReady(extra))
        return; // afterInit will wake the slot.
    if (frame)
        frame->complete_on_return = true;
    else
        dispatchScheduleAction(line, extra);
}

static void completeClose(tunnel_t *self, line_t *line)
{
    line_slot_extra_t *extra = slotExtra(line, self);
    assert(extra && completionReady(extra));
    if (! tunnelDispatchHasTime(line))
        return;
    if (extra->local_eof)
        finishSide(self, line, ! extra->finish_upstream, true);
    else if (! extra->cancel_drain)
    {
        // A transport can terminate here with an unused configured next hop.
        // Only a Finish actually received here can fulfill an observation.
        tunnel_t *peer = lineNeighbor(line, self, extra->finish_upstream);
        if (! peer || freshSlot(line, peer))
            settleFinish(line, self, extra->finish_upstream, extra->observed_finish);
        else
            finishSide(self, line, extra->finish_upstream, false);
    }
    if (! line->aborting)
        retireSlot(self, line, false);
}

static void leaveFrame(tunnel_dispatch_t *dispatch, tunnel_dispatch_frame_t *frame)
{
    closeInputs(frame);
    if (frame->complete_on_return && ! frame->line->aborting)
        completeClose(frame->target, frame->line);
    dispatch->active = frame->parent;
    // A packet transform can bypass itself from a flow or progress
    // callback. Retarget its queued suffix after its last frame leaves.
    if (frame->line->is_packet_line && ! tunnelIsEnabledForLine(frame->target, frame->line))
        mergePacketBypass(dispatch, frame->line, frame->target);
}

void tunnelCompleteFinish(tunnel_t *self, line_t *line)
{
    worker_t *worker = dispatchWorker(line);
    if (! tunnelFinishIsDeferred(self, line))
        return;
    wloopEnterOperation();
    if (tunnelDispatchHasTime(line))
        requestCompletion(line, slotExtra(line, self), currentFrame(self, line));
    wloopLeaveOperation(worker->loop);
}

void tunnelCloseSide(tunnel_t *self, line_t *line, bool upstream)
{
    worker_t *worker = dispatchWorker(line);
    assert(! line->is_packet_line);
    if (! lineCanStartWork(line, self))
        return;
    wloopEnterOperation();
    enterLine(line);
    if (beginClose(line))
    {
        line_slot_extra_t *extra              = ensureSlotExtra(line, self);
        extra->finish                         = kSlotFinishActive;
        extra->finish_upstream                = ! upstream;
        extra->finish_time_ms                 = getHRTimeUs() / 1000U;
        line->slot_storage[self->chain_index] = kLineSlotDeferred;
        dispatchRevokeSlot(line, extra, kRevokeOrdinary);
        if (sealEdge(line, self, upstream, true))
            finishSide(self, line, upstream, true);
    }
    leaveLine(line);
    wloopLeaveOperation(worker->loop);
}

void tunnelCloseAfterInput(tunnel_t *self, line_t *line, bool upstream)
{
    worker_t *worker = dispatchWorker(line);
    assert(! line->is_packet_line);
    if (! lineCanStartWork(line, self))
        return;
    line_slot_extra_t *extra = ensureSlotExtra(line, self);
    if (extra->input[upstream].sealed)
        return; // A received Finish already owns this endpoint.
    wloopEnterOperation();
    enterLine(line);
    if (beginClose(line))
    {
        extra->local_eof                      = true;
        line->slot_storage[self->chain_index] = kLineSlotRetiring;
        dispatchRevokeSlot(line, extra, kRevokeOrdinary);
        sealEdge(line, self, ! upstream, false);
        tunnel_dispatch_entry_t event = {
            .line = line, .start = self, .upstream = upstream, .kind = kTunnelFlowFinish, .time_us = getHRTimeUs()};
        discard                 submitFlow(&event, NULL);
    }
    leaveLine(line);
    wloopLeaveOperation(worker->loop);
}

void dispatchRunCallback(line_t *line, tunnel_t *self, TunnelDrainFn run, void *userdata)
{
    tunnel_dispatch_t *dispatch = &getCurrentWorker()->dispatch;
    assert(! dispatch->active);
    enterLine(line);
    tunnel_dispatch_frame_t frame = {.line = line, .target = self, .callback = true};
    dispatch->active              = &frame;
    run(userdata);
    leaveFrame(dispatch, &frame);
    leaveLine(line);
}

/* The first accepted Finish owns the slot. Normal handlers never relay
 * Finish themselves. A local EOF runs the adapter's input handler but
 * reserves the Finish toward its peer instead. */
static tunnel_payload_result_t deliverFinish(tunnel_dispatch_frame_t *frame, const tunnel_dispatch_entry_t *event)
{
    tunnel_t          *t     = frame->target;
    line_t            *line  = frame->line;
    line_slot_extra_t *extra = ensureSlotExtra(line, t);
    if (extra->finish != kSlotFinishNone)
        return kTunnelPayloadRefused;

    // Registration identifies a sender. Advance only when its Finish
    // reaches this hop. A local EOF or a competing close cannot stand in.
    line_direction_t *dir = &line->directions[frame->upstream];
    if (event->sender && dir->finish_owner == event->sender)
    {
        dir->finish_owner      = t;
        extra->observed_finish = true;
    }
    frame->finishing       = true;
    extra->finish          = kSlotFinishActive;
    extra->finish_upstream = frame->upstream;
    extra->finish_time_ms  = event->time_us / 1000U;
    if (extra->transition)
    {
        // This Finish now owns cleanup, even if its handler defers.
        tunnel_dispatch_entry_t *pending = extra->transition;
        dispatchUnlinkEvent(pending, false);
        settleEvent(pending, false);
        memoryFree(pending);
    }
    if (! frame->transparent)
        line->slot_storage[t->chain_index] = kLineSlotRetiring;
    dispatchRevokeSlot(line, extra, kRevokeOrdinary);
    invokeFlow(frame, NULL);
    if (tunnelDispatchHasTime(line) && extra->finish == kSlotFinishActive && (! frame->deferred || extra->cancel_drain))
        requestCompletion(line, extra, frame);
    return kTunnelPayloadInline;
}

static void checkGrantCancellation(const tunnel_payload_admission_t *admission, tunnel_t *target, line_t *line)
{
    if (admission && admission->cancel)
        admission->cancel(target, line);
}

/* Readiness precedes irreversible authorization. The queued head remains
 * linked and charged through all retries. A blocked inline submission
 * takes the ordinary enqueue path exactly once. */
static tunnel_payload_result_t deliverPayload(tunnel_dispatch_frame_t *frame, tunnel_dispatch_entry_t *event,
                                              tunnel_dispatch_entry_t *queued, bool *admitted)
{
    tunnel_t                         *t         = frame->target;
    line_t                           *line      = frame->line;
    const bool                        up        = frame->upstream;
    const tunnel_payload_admission_t *admission = ! frame->transparent ? admissionFor(t, up) : NULL;
    if (queued)
        ++line->directions[up].attempts;

    if (admission)
    {
        tunnel_payload_plan_t plan   = {0};
        tunnel_readiness_t    status = admission->check(t, line, event->payload, &plan);
        if (status == kPayloadReady && admission->prepare)
            status = admission->prepare(t, line, event->payload, &plan);
        if (status == kPayloadBlocked)
        {
            event->capacity_wait = true;
            if (queued)
            {
                queued->capacity_wait            = true;
                slotInput(line, t, up)->capacity = true;
                dispatchUpdateInput(line, t, up);
            }
            else if (! dispatchEnqueue(event))
            {
                checkGrantCancellation(admission, t, line);
                return kTunnelPayloadRefused;
            }
            if (admitted)
                *admitted = true;
            if (! line->aborting)
                admission->park(t, line, &plan);
            return kTunnelPayloadQueued;
        }
        if (status == kPayloadImpossible)
        {
            dispatchAbort(line);
            if (queued)
                dequeueEvent(event, queued, false);
            if (admission->impossible)
                admission->impossible(t, line, &plan);
            else
                checkGrantCancellation(admission, t, line);
            return kTunnelPayloadRefused;
        }
    }

    // Check the cursor arithmetic before an irreversible grant. Queued
    // buffers move to the delivered side without a release/reacquire gap.
    if (sbufGetLength(event->payload) > SIZE_MAX - tunnelInputBytes(t, line, up))
        dispatchAbort(line);
    if (! tunnelDispatchHasTime(line))
    {
        if (queued)
            dequeueEvent(event, queued, false);
        checkGrantCancellation(admission, t, line);
        return kTunnelPayloadRefused;
    }
    const bool charged = queued != NULL;
    if (charged)
        dequeueEvent(event, queued, true);
    const tunnel_payload_delivery_t *grant = &event->delivery;
    if (grant->commit)
    {
        const delivery_result_t result = grant->commit(grant->context);
        if (result != kDeliveryAccept)
        {
            if (result != kDeliveryDrop)
                dispatchAbort(line);
            if (charged)
                dispatchInputRelease(line, up, bufferbudgetGetCost(event->payload));
            checkGrantCancellation(admission, t, line);
            return kTunnelPayloadRefused;
        }
    }
    if (admitted)
        *admitted = true;
    invokePayload(frame, event->payload, charged);
    return kTunnelPayloadInline;
}

static void afterInit(line_t *line, tunnel_t *target, tunnel_t *predecessor)
{
    if (lineTunnelIsAttached(line, target) && slotExtra(line, target))
    {
        dispatchUpdateInput(line, target, true);
        dispatchUpdateInput(line, target, false);
    }
    line_slot_extra_t *extra = slotExtra(line, predecessor);
    if (extra && extra->init_held)
    {
        extra->init_held = extra->hold_uploads = false;
        dispatchUpdateInput(line, predecessor, true);
        dispatchUpdateInput(line, predecessor, false);
        if (completionReady(extra) && ! line->aborting)
            dispatchScheduleAction(line, extra);
    }
    dispatchNotify(line, true);
    dispatchNotify(line, false);
    dispatchWakeProgress(line);
}

static tunnel_payload_result_t deliver(tunnel_dispatch_entry_t *event, tunnel_dispatch_entry_t *queued, bool *admitted)
{
    line_t            *line     = event->line;
    tunnel_t          *t        = event->start;
    const bool         up       = event->upstream;
    tunnel_dispatch_t *dispatch = &getCurrentWorker()->dispatch;
    const bool         packet   = line->is_packet_line;
    const bool         init     = ! packet && event->kind == kTunnelFlowInit;
    bool               valid    = tunnelDispatchHasTime(line);
    if (packet)
        valid = valid && (! event->packet_reply || tunnelIsEnabledForLine(event->sender, line));
    else if (init)
        valid = valid && lineTunnelIsAttached(line, event->sender) && freshSlot(line, t);
    else
        valid = valid && lineTunnelIsAttached(line, t);

    if (queued && (! valid || packet || event->kind != kTunnelFlowPayload))
        dequeueEvent(event, queued, false);
    if (! valid)
    {
        if (event->capacity_wait)
            checkGrantCancellation(admissionFor(t, up), t, line);
        if (init && freshSlot(line, t))
        {
            cancelEvents(line, t);
            releaseSlotExtra(line, t);
        }
        return kTunnelPayloadRefused;
    }
    if (init)
    {
        const bool joined = lineRegisterParticipant(line, t);
        assert(joined);
        discard joined;
        dispatchFlowAttach(line, t, event->sender);
    }
    assert(packet || ! activeFrame(dispatch, line, t));
    tunnel_dispatch_frame_t frame  = {.line     = line,
                                      .target   = t,
                                      .parent   = dispatch->active,
                                      .upstream = up,
                                      .kind     = event->kind,

                                      .transparent = tunnelIsTransparentForLine(t, line)};
    frame.time_us[up]              = event->time_us;
    frame.delivery_ms              = event->delivery_ms;
    dispatch->active               = &frame;
    tunnel_payload_result_t result = kTunnelPayloadInline;
    if (packet)
        invokeFlow(&frame, event->payload);
    else if (event->kind == kTunnelFlowFinish)
        result = deliverFinish(&frame, event);
    else if (event->kind == kTunnelFlowPayload)
        result = deliverPayload(&frame, event, queued, admitted);
    else
        invokeFlow(&frame, NULL);
    leaveFrame(dispatch, &frame);
    if (init)
        afterInit(line, t, event->sender);
    return result;
}

/* New roots respect all runnable work on their line. A nested forward
 * may use an idle hop, without pulling another receiver's older work
 * into this traversal. A progress callback is a protected root with no direction. */
static bool canEnter(const tunnel_dispatch_entry_t *event)
{
    const tunnel_dispatch_frame_t *active = getCurrentWorker()->dispatch.active;
    line_t                        *line   = event->line;
    bool                           up     = event->upstream;
    if ((! active || active->callback) && line->runnable_event_count)
        return false;
    if (active && (active->line != line || active->cleaning || (! active->callback && active->upstream != up)))
        return false;
    const line_slot_extra_t *extra = slotExtra(line, event->start);
    if (! extra)
        return true;
    const tunnel_input_t *input = &extra->input[up];
    if (line->is_packet_line)
        return ! input->pending;
    if (extra->transition || extra->input[0].finish || extra->input[1].finish)
        return false;
    if (event->kind == kTunnelFlowFinish)
        return ! extra->init_held && ! input->pending && extra->input[! up].pending == extra->input[! up].parked &&
               ! extra->action.next;
    if (event->kind == kTunnelFlowPayload && (inputHeld(input) || (extra->hold_uploads && up)))
        return false;
    return ! input->pending;
}

static tunnel_payload_result_t submitFlow(tunnel_dispatch_entry_t *event, bool *admitted)
{
    line_t            *line      = event->line;
    tunnel_dispatch_t *dispatch  = &getCurrentWorker()->dispatch;
    tunnel_t          *t         = event->start;
    const bool         init      = ! line->is_packet_line && event->kind == kTunnelFlowInit;
    const bool         wait_init = ! init && ! line->is_packet_line && ! lineTunnelIsAttached(line, t);
    if (wait_init && ! awaitsInit(line, t))
        return kTunnelPayloadRefused;
    const bool busy = ! line->is_packet_line && activeFrame(dispatch, line, t) != NULL;
    if (! wait_init && ! busy && canEnter(event))
        return deliver(event, NULL, admitted);

    if (! dispatchEnqueue(event))
        return kTunnelPayloadRefused;
    if (admitted)
        *admitted = true;
    if (init)
    {
        line_slot_extra_t    *prev     = ensureSlotExtra(line, event->sender);
        const tunnel_input_t *incoming = &prev->input[true];
        // An independent attempt cannot jump an already runnable Finish.
        if (! incoming->finish || (incoming->payloads && inputHeld(incoming)))
        {
            prev->init_held = true;
            // Already runnable input keeps its place. Only data released
            // from a gate needs the next Init handoff to finish first.
            prev->hold_uploads = inputHeld(incoming);
            dispatchUpdateInput(line, event->sender, true);
            dispatchUpdateInput(line, event->sender, false);
        }
    }
    return kTunnelPayloadQueued;
}

static tunnel_payload_result_t dispatchDirectional(worker_t *worker, tunnel_t *start, line_t *line,
                                                   tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                                                   tunnel_t *sender, bool *admitted,
                                                   const tunnel_payload_delivery_t *delivery)
{
    tunnel_dispatch_t       *dispatch = &worker->dispatch;
    tunnel_dispatch_frame_t *frame    = dispatch->active;
    const bool               local    = frame && frame->line == line;
    const bool               packet   = line->is_packet_line;
    if (! packet)
    {
        if (UNLIKELY(line->creator == NULL))
        {
            LOGF("Flow event on a normal line with no registered creator");
            abortProgramNow(1);
        }
        if (UNLIKELY(kind == kTunnelPacketPause || kind == kTunnelPacketResume))
        {
            LOGF("Packet pressure events require a worker packet line");
            abortProgramNow(1);
        }
        if (UNLIKELY(upstream ? kind == kTunnelFlowEst : kind == kTunnelFlowInit))
        {
            LOGF("%s is only valid on a packet line", upstream ? "Upstream Est" : "Downstream Init");
            abortProgramNow(1);
        }
    }
    if (! lineIsAlive(line) || dispatch->stopping || wloopIsQuiescing(worker->loop) || ! tunnelDispatchHasTime(line))
        return kTunnelPayloadRefused;
    tunnel_dispatch_entry_t event = {
        .line = line, .sender = sender, .kind = kind, .upstream = upstream, .payload = payload};
    if (packet)
    {
        event.sender       = local ? frame->target : NULL;
        event.packet_reply = payload && local && ! frame->callback && frame->upstream != upstream &&
                             tunnelIsEnabledForLine(event.sender, line);
        start = resolveTarget(start, line, upstream);
    }
    else
    {
        // Only WW can issue an ordered normal Finish.
        if (kind == kTunnelFlowFinish ||
            (local && (frame->cleaning || (! frame->transparent && ! tunnelIsEnabledForLine(frame->target, line)))))
            return kTunnelPayloadRefused;

        if (kind == kTunnelFlowInit)
        {
            if (! sender)
                sender = start->prev;
            if (! sender || ! lineCanStartWork(line, sender) || ! selectEdge(line, sender, start))
                return kTunnelPayloadRefused;
            event.sender = sender;
        }
        else
        {
            if (sender)
            {
                if ((! local || sender != frame->target) && ! lineCanStartWork(line, sender))
                    return kTunnelPayloadRefused;
                start = lineNeighbor(line, sender, upstream);
                if (! start)
                    return kTunnelPayloadRefused;
            }
            else
                event.sender = lineNeighbor(line, start, ! upstream);
            const tunnel_input_t *input = slotInput(line, start, upstream);
            if (input && input->sealed)
                return kTunnelPayloadRefused;
        }
    }

    assert(start);
    event.start = start;
    if (payload)
    {
        // Watchdogs compare against the loop clock frozen at submission,
        // even if another timer advances it before the receiver runs.
        // Per-item timing (e.g. fragment selection) needs microseconds.
        event.delivery_ms = local && frame->kind == kTunnelFlowPayload && frame->upstream == upstream
                                ? frame->delivery_ms
                                : wloopNowMonotonicMS(worker->loop);
        event.time_us     = local && frame->timed[upstream] ? frame->time_us[upstream] : getHRTimeUs();
    }
    if (delivery)
        event.delivery = *delivery;
    return submitFlow(&event, admitted);
}

static tunnel_payload_result_t dispatchSubmission(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream,
                                                  sbuf_t *payload, tunnel_t *sender, bool *admitted,
                                                  const tunnel_payload_delivery_t *delivery)
{
    worker_t  *worker = dispatchWorker(line);
    const bool outer  = ! worker->dispatch.active;
    if (outer)
        wloopEnterOperation();
    const bool held = lineIsAlive(line);
    if (held)
        enterLine(line);
    const tunnel_payload_result_t result =
        dispatchDirectional(worker, start, line, kind, upstream, payload, sender, admitted, delivery);
    if (result == kTunnelPayloadRefused)
        discardPayload(line, payload);
    if (delivery && result != kTunnelPayloadQueued)
        delivery->settle(delivery->context, result == kTunnelPayloadInline);
    if (held)
        leaveLine(line);
    if (outer)
        wloopLeaveOperation(worker->loop);
    return result;
}

void tunnelDispatchFlow(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                        tunnel_t *sender)
{
    discard dispatchSubmission(start, line, kind, upstream, payload, sender, NULL, NULL);
}

tunnel_payload_result_t tunnelSubmitPayload(tunnel_t *self, line_t *line, bool upstream, sbuf_t *payload,
                                            bool *admitted, const tunnel_payload_delivery_t *delivery)
{
    assert(self && ! line->is_packet_line && payload);
    assert(! delivery || (delivery->commit && delivery->settle));
    // Both inline entry and a rejected commit can release or reuse the
    // caller's descriptor. Its settlement context has a separate lifetime.
    const tunnel_payload_delivery_t grant = delivery ? *delivery : (tunnel_payload_delivery_t) {0};
    return dispatchSubmission(
        NULL, line, kTunnelFlowPayload, upstream, payload, self, admitted, delivery ? &grant : NULL);
}

static void serviceAction(line_t *line)
{
    line_slot_extra_t *extra = list_first_entry(&line->actions, line_slot_extra_t, action);
    tunnel_t          *t     = extra->target;
    removeAction(line, extra);
    for (unsigned up = 0; up < 2; ++up)
    {
        if (extra->input[up].discard_payloads)
        {
            extra->input[up].discard_payloads = false;
            clearInput(line, up, &extra->input[up]);
            cancelMatching(line, t, up);
            // A settlement can complete this slot's ordered close.
            if (line->aborting || ! lineTunnelIsAttached(line, t))
                return;
            dispatchApplyInputResult(t, line, up, kInputReady);
        }
    }
    if (line->aborting)
        return;

    if (extra->cancel_drain && ! extra->init_held &&
        (extra->finish != kSlotFinishNone || (! extra->input[0].runnable && ! extra->input[1].runnable)))
    {
        retireSlot(t, line, false);
        return;
    }
    if (completionReady(extra))
    {
        completeClose(t, line);
        return;
    }
}

static size_t serviceEvent(line_t *line)
{
    tunnel_dispatch_entry_t *queued = dispatchFirstEvent(line);
    tunnel_dispatch_entry_t  event  = *queued;
    if (event.transition)
    {
        dequeueEvent(&event, queued, false);
        settleTransition(event.start, line, event.transition);
        settleEvent(&event, true);
        return 0;
    }
    const tunnel_payload_result_t result = deliver(&event, queued, NULL);
    if (result == kTunnelPayloadQueued)
        return 0;
    settleEvent(&event, result == kTunnelPayloadInline);
    return result == kTunnelPayloadInline ? event.cost.bytes : 0;
}

static size_t serviceLine(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    line_t            *line     = list_first_entry(&dispatch->runnable, line_t, dispatch_link);
    assert(! line->servicing && ! line->aborting && line->runnable_event_count &&
           line->dispatch_queue == &dispatch->runnable);
    enterLine(line);
    line->servicing = true;
    setDispatchQueue(line, NULL);
    size_t bytes = 0;
    if (tunnelDispatchHasTime(line))
    {
        if (queueHasEntries(&line->actions))
            serviceAction(line);
        else
            bytes = serviceEvent(line);
    }
    dispatchWakeProgress(line);
    // Cleanup can wake another line. Keep this line off the ready list
    // until those newly runnable lines have taken their places.
    settleAborts(dispatch);
    line->servicing = false;
    dispatchSchedule(worker, line);
    leaveLine(line);
    return bytes;
}

/* A fairness wake grants the next pass only after the captured callback
 * has returned. Intervening exits cannot replenish either allowance. */
static void resumeDispatch(void *userdata)
{
    worker_t *worker = userdata;
    assert(currentThreadOwnsWorker(worker->wid) && ! worker->dispatch.stopping);
    worker->loop->on_boundary = dispatchBoundary;
}

static void drive(void *userdata)
{
    worker_t          *worker   = userdata;
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    wloop_t           *loop     = worker->loop;
    assert(! dispatch->active && ! dispatch->driving);
    const bool yielded = wloopDeferPending(&dispatch->wake);
    unsigned   events  = yielded ? 0 : kTunnelDispatchQuantum;
    if (! yielded)
        dispatch->progress_left = kTunnelDispatchQuantum;
    size_t allowance = 2U * kTunnelPayloadHandoffBytes;
    for (;;)
    {
        dispatch->driving = true;
        settleAborts(dispatch);
        if (dispatch->stopping || wloopIsQuiescing(loop))
            break;
        if (events && allowance && queueHasEntries(&dispatch->runnable))
        {
            --events;
            size_t bytes = serviceLine(worker);
            allowance    = bytes < allowance ? allowance - bytes : 0;
            continue;
        }
        if (! dispatch->progress_left || ! queueHasEntries(&dispatch->progress_ready))
            break;
        --dispatch->progress_left;
        dispatch->driving = false;
        dispatchRunProgress(dispatch);
    }
    dispatch->driving = false;
    loop->on_boundary = NULL;
    if (dispatch->stopping || wloopIsQuiescing(loop))
        return;
    if (queueHasEntries(&dispatch->runnable) || queueHasEntries(&dispatch->progress_ready))
    {
        if (! wloopDeferPending(&dispatch->wake) && ! wloopDefer(loop, &dispatch->wake, resumeDispatch, worker))
        {
            LOGF("Failed to schedule tunnel dispatch on a live owner loop");
            abortProgramNow(1);
        }
    }
}

static void dispatchBoundary(wloop_t *loop)
{
    worker_t *worker = tryGetCurrentWorker();
    if (UNLIKELY(! worker || worker->loop != loop))
    {
        LOGF("Tunnel callback boundary outside its owning worker");
        abortProgramNow(1);
    }
    if (worker->dispatch.stopping)
    {
        if (worker->dispatch.draining)
            drive(worker);
        return;
    }
    if (wloopIsQuiescing(loop))
        drive(worker);
    else
        wloopInvokeNormalCallback(loop, drive, worker);
}

void tunnelDispatchQuiesce(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(worker->loop && ! dispatch->active && ! dispatch->driving);
    dispatch->stopping        = true;
    worker->loop->on_boundary = NULL;
    if (dispatch->closing)
        localidletableQuiesce(dispatch->closing);
    dispatchCancelProgress(dispatch);
    if (wloopDeferPending(&dispatch->wake))
        discard wloopDeferCancel(worker->loop, &dispatch->wake);
}

static void cancelLineQueue(struct list_head *queue)
{
    while (queueHasEntries(queue))
    {
        line_t *line = list_first_entry(queue, line_t, dispatch_link);
        assert(line->dispatch_queue == queue);
        if (line->is_packet_line)
            cancelEvents(line, NULL);
        else
            dispatchAbort(line);
    }
}

void tunnelDispatchDrain(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(worker->loop && dispatch->stopping && ! wloopDeferPending(&dispatch->wake));
    dispatch->draining = true;
    wloopEnterOperation();
    if (dispatch->closing)
        localidletableDrainItems(dispatch->closing);
    // Mark every queued normal line before cleanup can open a sibling's
    // last empty gate. Recheck both queues for work created by cleanup.
    do
    {
        cancelLineQueue(&dispatch->runnable);
        cancelLineQueue(&dispatch->parked);
        drive(worker);
    } while (queueHasEntries(&dispatch->runnable) || queueHasEntries(&dispatch->parked));
    if (dispatch->closing)
    {
        localidletableDestroy(dispatch->closing);
        dispatch->closing = NULL;
    }
    wloopLeaveOperation(worker->loop);
    assert(! queueHasEntries(&dispatch->runnable) && ! queueHasEntries(&dispatch->parked) &&
           ! queueHasEntries(&dispatch->aborts) && ! queueHasEntries(&dispatch->progress_ready) &&
           ! queueHasEntries(&dispatch->progress_parked));
}
