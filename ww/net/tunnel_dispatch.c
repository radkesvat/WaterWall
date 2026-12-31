#include "local_widle_table.h"
#include "objects/node.h"
#include "packet_tunnel.h"
#include "tunnel_dispatch_internal.h"

static void dispatchBoundary(wloop_t *loop);
static void cancelEvents(line_t *line, tunnel_t *receiver);
static void disarmClose(line_t *line);
static void settleFinish(line_t *line, tunnel_t *owner, bool upstream, bool delivered);
static void finishSide(tunnel_t *self, line_t *line, bool upstream, bool reserved, line_failure_t rejection);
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
        resetDispatchSlot(dispatchSlot(line, fresh));
    disarmClose(line);
    settleFinish(line, NULL, true, false);
    settleFinish(line, NULL, false, false);
    dispatchReleaseBindings(line);
    clearRoute(line);
    --line->lifetime_holds;
    dispatchWakeProgress(line);
    if (line->failure.cause != kLineFailureNone)
        dispatchCountFailure(getCurrentWorker(), line);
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
    return slotInput(line, self, up)->delivered.first != NULL;
}

size_t tunnelInputBytes(tunnel_t *self, line_t *line, bool up)
{
    const tunnel_dispatch_frame_t *frame = activeFrame(&dispatchWorker(line)->dispatch, line, self);
    if (frame && frame->opened[up])
        return dispatchInputBytes(&frame->views[up]);
    return slotInput(line, self, up)->delivered.bytes;
}

/* Cache resting cursors only. lineDrainableCost adds active views. */
static void accountDrainable(line_t *line, bool up, const tunnel_input_t *input, bool add)
{
    if (! inputDrainable(input) || ! input->delivered.first)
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
    if (slotInput(line, self, up)->drainable == drainable)
        return;
    tunnel_input_t *input = &bindDispatchSlot(line, self)->input[up];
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

bool tunnelStagePipeInput(tunnel_t *wrapper, line_t *line, bool up, sbuf_t *piece)
{
    assert(wrapper->is_pipe_wrapper && lineTunnelIsAttached(line, wrapper));
    // Migration can run inside the child after its wrapper has handed
    // off the entire item. The old view must be empty on return. Keep
    // the prefix before any later carrier arrivals queued at the wrapper.
    const tunnel_dispatch_frame_t *frame = activeFrame(&dispatchWorker(line)->dispatch, line, wrapper);
    assert(! frame || ! frame->opened[up] || ! inputHasItem(&frame->views[up]));
    discard frame;
    input_t saved;
    dispatchInputOpen(&saved, wrapper, line, up, false, piece, getHRTimeUs(), false);
    dispatchInputClose(&saved, ! line->aborting);
    return ! line->aborting;
}

static void closeInputs(tunnel_dispatch_frame_t *frame)
{
    line_t   *line = frame->line;
    tunnel_t *t    = frame->target;
    for (unsigned up = 0; up < 2; ++up)
    {
        if (! frame->opened[up])
            continue;
        const bool keep = ! line->is_packet_line && ! line->aborting && lineTunnelIsAttached(line, t) &&
                          ! tunnelIsTransparentForLine(t, line) && ! slotInput(line, t, up)->discard_payloads;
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
 * former can carry a delivery obligation. */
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
    if (line->pending_init != target)
        return false;
    // The Init reservation is unlinked before attachment. An earlier
    // Finish can still retire the selected predecessor before delivery.
    tunnel_t *prev = lineNeighbor(line, target, false);
    assert(prev && freshSlot(line, target));
    return lineTunnelIsAttached(line, prev);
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
    line_dispatch_slot_t *slot = dispatchSlot(line, relay);
    if (! slot->target || activeFrame(dispatch, line, relay) != NULL)
        return;
    for (unsigned up = 0; up < 2; ++up)
    {
        if (slot->input[up].pending == 0)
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
            ++bindDispatchSlot(line, it->start)->input[up].pending;
            if (--slot->input[up].pending == 0)
                break;
        }
        assert(slot->input[up].pending == 0);
    }
    dispatchRevokeSlot(line, slot, kRevokeAll);
    resetDispatchSlot(slot);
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
    if (! dispatch->driving && dispatch->phase != kDispatchQuiesced)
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

void dispatchAbort(line_t *line, tunnel_t *source, line_failure_t cause, line_failure_direction_t direction, int error)
{
    if (line->aborting || ! lineIsAlive(line))
        return;
    assert(! line->is_packet_line && line->creator);
    worker_t *worker = dispatchWorker(line);
    dispatchRecordFailure(line, source, cause, direction, error);
    line->failure.abort_cause = cause == kLineFailureUnspecified ? line->failure.cause : cause;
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
    if (dispatch->phase == kDispatchDraining && ! dispatch->active && ! dispatch->driving)
        settleAborts(dispatch);
}

void tunnelFailLine(tunnel_t *self, line_t *line)
{
    tunnelFailLineWithCause(self, line, kLineFailureUnspecified, 0);
}

void tunnelFailLineWithCause(tunnel_t *self, line_t *line, line_failure_t cause, int error)
{
    worker_t *worker = dispatchWorker(line);
    if (UNLIKELY(! lineHasNormalSlot(line, self) || cause <= kLineFailureNone || cause >= kLineFailureCount))
    {
        LOGF("Abort requires a managed normal line, a participant and a valid failure cause");
        abortProgramNow(1);
    }
    wloopEnterOperation();
    if (cause == kLineFailureUnspecified && ! dispatchAdmitsNormal(worker))
        cause = kLineFailureShutdown;
    dispatchAbort(line, self, cause, kLineFailureNoDirection, error);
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
    dispatchAbort(
        line, NULL, item->expiring ? kLineFailureCloseDeadline : kLineFailureShutdown, kLineFailureNoDirection, 0);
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
        dispatchAbort(line, NULL, kLineFailureCloseDeadline, kLineFailureNoDirection, 0);
    return ! line->aborting;
}

static bool beginClose(line_t *line)
{
    worker_t          *worker   = dispatchWorker(line);
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    if (line->aborting)
        return false;
    if (! dispatchAdmitsNormal(worker))
    {
        dispatchAbort(line, NULL, kLineFailureShutdown, kLineFailureNoDirection, 0);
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
        dispatchAbort(line, NULL, kLineFailureCapacity, kLineFailureNoDirection, 0);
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
    worker_t *worker = dispatchWorker(line);
    assert(! line->is_packet_line);
    if (! lineIsAlive(line) || ! dispatchAdmitsNormal(worker) || line->aborting)
        return false;
    if (deadlineReached(line))
    {
        if (enforce_deadline)
            dispatchAbort(line, NULL, kLineFailureCloseDeadline, kLineFailureNoDirection, 0);
        return false;
    }
    if (! lineTunnelIsAttached(line, self))
        return false;
    const line_dispatch_slot_t *slot = dispatchSlot(line, self);
    if (slot->input[! upstream].sealed || slot->cleaning)
        return false;
    tunnel_t *target = lineNeighbor(line, self, upstream);
    if (! target || (! lineTunnelIsAttached(line, target) && ! awaitsInit(line, target)))
        return false;
    return ! slotInput(line, target, upstream)->sealed;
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
    return slotInput(line, self, ! upstream)->sealed;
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
    discard               dispatchWorker(line);
    line_dispatch_slot_t *slot = dispatchSlot(line, self);
    assert(slot->finish != kSlotFinishNone);
    return slot->finish_time_ms;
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
    if (entry->delivery.context_size)
    {
        memoryFree(entry->delivery.context);
        dispatchInputRelease(line, entry->upstream, (buffer_budget_cost_t) {.charge = entry->delivery.context_size});
        // Cancellation can run outside serviceLine. Unlinking the event
        // left the line parked while the copied grant was still charged.
        dispatchSchedule(getCurrentWorker(), line);
    }
    if (! line->is_packet_line)
        dispatchNotify(line, entry->upstream);
    if (entry->release_line)
        lineUnref(line);
}

/* Free the delivery record before the receiver can spend its space. */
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
        line_dispatch_slot_t *slot = dispatchSlot(line, receiver);
        pending                    = &slot->pending;
        if (direction >= 0)
            pending = &slot->input[direction].queued;
        if (! queueHasEntries(pending))
            return;
    }
    struct list_head removed;
    list_init(&removed);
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
        settleEvent(entry, false);
        memoryFree(entry);
    }
    dispatchWakeProgress(line);
}

static void cancelEvents(line_t *line, tunnel_t *receiver)
{
    cancelMatching(line, receiver, -1);
}

void dispatchScheduleAction(line_t *line, line_dispatch_slot_t *slot)
{
    if (! slot->action.next)
    {
        list_add_tail(&slot->action, queueHead(&line->actions));
        ++line->runnable_event_count;
        dispatchSchedule(getCurrentWorker(), line);
    }
}

static void removeAction(line_t *line, line_dispatch_slot_t *slot)
{
    if (slot->action.next)
    {
        dispatchUnlink(&slot->action);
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
    const tunnel_input_t *input = slotInput(line, self, upstream);
    if (! input->payloads && ! (input->gates & kInputCallback) && ! tunnelInputHasItem(self, line, upstream))
        return;
    // The first inline delivery may still live entirely in its callback.
    // Keep that borrowed view valid through return, then skip retention.
    line_dispatch_slot_t *slot             = bindDispatchSlot(line, self);
    slot->input[upstream].discard_payloads = true;
    dispatchScheduleAction(line, slot);
    wloopRequestBoundary(worker->loop);
}

/* Both endpoints forget pressure from the closed edge immediately.
 * Accepted payloads and their local gates still precede Finish. */
static void sealInput(line_t *line, tunnel_t *t, bool upstream, bool surviving)
{
    line_dispatch_slot_t *slot  = bindDispatchSlot(line, t);
    tunnel_input_t       *input = &slot->input[upstream];
    input->sealed               = true;
    dispatchFlowSealed(line, slot, upstream);
    if (surviving && slot->input[! upstream].sealed)
    {
        slot->cancel_drain = true;
        // Cleanup can wait behind a full quantum. Cancel drains now,
        // keeping ordinary work only while earlier input is still active.
        dispatchRevokeSlot(line, slot, lineCanStartWork(line, t) ? kRevokeDrains : kRevokeAll);
        dispatchScheduleAction(line, slot);
    }
    dispatchNotify(line, ! upstream);
    dispatchWakeProgress(line);
}

static bool sealEdge(line_t *line, tunnel_t *self, bool upstream, bool retaining)
{
    tunnel_t *peer = lineNeighbor(line, self, upstream);
    if (! peer || (! lineTunnelIsAttached(line, peer) && ! awaitsInit(line, peer)))
        return false;
    if (slotInput(line, self, ! upstream)->sealed)
        return false;
    sealInput(line, self, ! upstream, retaining);
    sealInput(line, peer, upstream, true);
    return true;
}

static bool atRouteEnd(line_t *line, tunnel_t *self)
{
    return lineNeighbor(line, self, true) == NULL;
}

void tunnelSetOpenFailureRole(tunnel_t *self, line_t *line, tunnel_open_failure_role_t role)
{
    discard dispatchWorker(line);
    assert(lineHasNormalSlot(line, self) && lineTunnelIsAttached(line, self));
    assert(role == kOpenFailureStop || role == kOpenFailureRelay || role == kOpenFailureAnswer);
    assert(role == kOpenFailureStop || (lineSlotPhase(line, self) == kLineSlotActive && atRouteEnd(line, self)));
    bindDispatchSlot(line, self)->open_role = role;
}

/* Start on the client side of the failed endpoint. Transparency alone
 * says nothing about a protocol's earlier promises to its client. */
static bool canAnswerOpenFailure(line_t *line, tunnel_t *first)
{
    for (tunnel_t *t = first; t; t = lineNeighbor(line, t, false))
    {
        const line_dispatch_slot_t *slot = dispatchSlot(line, t);
        if ((! lineCanStartWork(line, t) && ! tunnelIsTransparentForLine(t, line)) ||
            ! lineInputIsStream(line, t, true) || ! tunnelCanSend(t, line, false))
            return false;
        if (slot->open_role == kOpenFailureAnswer)
            return ! tunnelIsTransparentForLine(t, line) && ! tunnelStreamReaderGone(t, line, false);
        if (slot->open_role != kOpenFailureRelay)
            return false;
    }
    return false;
}

bool tunnelTryRejectOpen(tunnel_t *self, line_t *line, line_failure_t cause, int error)
{
    worker_t *worker = dispatchWorker(line);
    if (! lineHasNormalSlot(line, self) || ! lineTunnelIsAttached(line, self) ||
        (cause != kLineFailureDns && cause != kLineFailureSetup && cause != kLineFailureConnect &&
         cause != kLineFailureConnectTimeout))
        return false;

    dispatchRecordFailure(line, self, cause, kLineFailureUpload, error);
    if (! lineCanStartWork(line, self) || line->close_item || lineIsFallback(line) || ! atRouteEnd(line, self) ||
        ! lineInputIsStream(line, self, true) || ! tunnelCanSend(self, line, false) ||
        ! canAnswerOpenFailure(line, lineNeighbor(line, self, false)))
        return false;

    /* A WIO terminal callback has control authority only. Seal and
     * revoke immediately, but let Init and any active grants unwind
     * before canceling older uploads or delivering protocol work. */
    wloopEnterOperation();
    if (beginClose(line))
    {
        line_dispatch_slot_t *slot            = bindDispatchSlot(line, self);
        line->slot_storage[self->chain_index] = kLineSlotRetiring;
        slot->rejected_open                   = cause;
        dispatchRevokeSlot(line, slot, kRevokeAll);
        if (sealEdge(line, self, false, false))
            dispatchScheduleAction(line, slot);
        else
            dispatchAbort(line, self, kLineFailureDelivery, kLineFailureDownload, 0);
    }
    wloopLeaveOperation(worker->loop);
    return true;
}

line_failure_t tunnelOpenFailure(tunnel_t *self, line_t *line)
{
    const tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    if (! frame || ! frame->finishing || frame->upstream || line->aborting)
        return kLineFailureNone;
    const line_dispatch_slot_t *slot = dispatchSlot(line, self);
    return slot->open_role == kOpenFailureAnswer ? slot->rejected_open : kLineFailureNone;
}

/* Revoke entry before releasing any callbacks' owner storage. A cleared
 * transparent relay still has its selected edges and received pressure. */
static void retireSlot(tunnel_t *t, line_t *line, bool transparent)
{
    tunnel_dispatch_t    *dispatch = &getCurrentWorker()->dispatch;
    line_dispatch_slot_t *slot     = bindDispatchSlot(line, t);
    assert(lineTunnelIsAttached(line, t) && ! slot->cleaning);
    const bool owed                    = ! tunnelIsTransparentForLine(t, line);
    line->slot_storage[t->chain_index] = kLineSlotRetiring;
    slot->cleaning                     = true;
    tunnel_dispatch_frame_t frame      = {.parent = dispatch->active, .target = t, .line = line, .cleaning = true};
    dispatch->active                   = &frame;
    dispatchRevokeSlot(line, slot, kRevokeAll);
    if (! transparent)
    {
        removeAction(line, slot);
        cancelEvents(line, t);
        // A canceled drain cannot forward the Finish it received. A sender's
        // queued Finish can still reach its next hop after the sender retires.
        if (slot->cancel_drain && slot->observed_finish && ! line->aborting)
            settleFinish(line, t, slot->finish_upstream, false);
    }
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_input_t *input = &slot->input[up];
        clearInput(line, up, input);
        if (input->gates)
            dispatchSetInputGate(line, t, up, kInputAllGates, false);
        else if (transparent)
            dispatchUpdateInput(line, t, up);
    }
    dispatchFlowRetire(line, slot, transparent);
    if (owed && t->onLineCleanup)
        t->onLineCleanup(t, line, line->aborting ? kLineCleanupAbort : kLineCleanupNormal);
    debugAssertZeroBuf(lineGetState(line, t), t->lstate_size);
    dispatch->active                   = frame.parent;
    slot->cleaning                     = false;
    line->slot_storage[t->chain_index] = transparent ? kLineSlotTransparent : kLineSlotRetired;
    if (! transparent)
    {
        assert(line->participant_count);
        --line->participant_count;
        resetDispatchSlot(slot);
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
                resetDispatchSlot(dispatchSlot(line, fresh));
            settleFinish(line, NULL, true, false);
            settleFinish(line, NULL, false, false);
            for (tunnel_t *t = lineNeighbor(line, owner, true); t; t = lineNeighbor(line, t, true))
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
            dispatchAbort(line, self, kLineFailureMisuse, kLineFailureNoDirection, 0);
            return;
        }
        retireSlot(self, line, true);
        if (! dispatchSlot(line, self)->close || line->aborting)
            return;
        // A terminal resource callback won during transparent cleanup.
        if (! beginClose(line))
            return;
    }
    const bool up   = sealEdge(line, self, true, false);
    const bool down = sealEdge(line, self, false, false);
    retireSlot(self, line, false);
    if (up)
        finishSide(self, line, true, true, kLineFailureNone);
    if (down)
        finishSide(self, line, false, true, kLineFailureNone);
}

/* A middle hop can finish its protocol before opening its configured
 * output. In that case the fresh default only establishes eligibility.
 * It remains outside the selected path, even during cleanup. */
static bool canMakeTransparent(const tunnel_t *self, const line_t *line)
{
    if (self == line->creator || ! self->next)
        return false;
    const tunnel_t *selected = lineNeighbor(line, self, true);
    return selected ? selected == self->next : self->next->prev == self && freshSlot(line, self->next);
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
    line_dispatch_slot_t *slot = bindDispatchSlot(line, self);
    if (slot->cleaning)
    {
        if (request == kTransitionClose)
            slot->close = true;
        return;
    }
    if (UNLIKELY(request == kTransitionTransparent && ! canMakeTransparent(self, line)))
    {
        LOGF("Only a middle relay can become transparent");
        abortProgramNow(1);
    }
    if (UNLIKELY(slot->finish == kSlotFinishActive && ! tunnelFinishIsDeferred(self, line)))
    {
        LOGF("A received Finish retires its own slot on return");
        abortProgramNow(1);
    }
    if (slot->finish != kSlotFinishNone || slot->local_eof)
        return;
    wloopEnterOperation();
    enterLine(line);
    if (request == kTransitionTransparent || beginClose(line))
    {
        line->slot_storage[self->chain_index] = kLineSlotRetiring;
        if (slot->transition)
        {
            if (request > slot->transition->transition)
                slot->transition->transition = request;
        }
        else if ((active && active->line != line) || (slot->init_held && request == kTransitionClose))
        {
            dispatchRevokeSlot(line, slot, kRevokeOrdinary);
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

static void finishSide(tunnel_t *self, line_t *line, bool upstream, bool reserved, line_failure_t rejection)
{
    /* An unsuccessful opening cannot stand in for observed delivery. */
    if (rejection != kLineFailureNone)
        settleFinish(line, self, upstream, false);
    if (! tunnelDispatchHasTime(line))
        return;
    tunnel_t *peer = lineNeighbor(line, self, upstream);
    if (! peer || (! lineTunnelIsAttached(line, peer) && (! reserved || ! awaitsInit(line, peer))) ||
        (! reserved && ! sealEdge(line, self, upstream, false)))
    {
        settleFinish(line, self, upstream, false);
        return;
    }
    const line_dispatch_slot_t *slot = dispatchSlot(line, peer);
    if (slot->finish != kSlotFinishNone || slot->local_eof || slot->input[upstream].finish)
    {
        settleFinish(line, self, upstream, false);
        return;
    }
    tunnel_dispatch_entry_t event = {.line          = line,
                                     .start         = peer,
                                     .sender        = self,
                                     .kind          = kTunnelFlowFinish,
                                     .rejected_open = rejection,
                                     .upstream      = upstream,
                                     .time_us       = getHRTimeUs()};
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
static bool completionReady(const line_dispatch_slot_t *slot)
{
    return slot->finish == kSlotFinishCompleting && ! slot->init_held;
}

static void requestCompletion(line_t *line, line_dispatch_slot_t *slot, tunnel_dispatch_frame_t *frame)
{
    assert(slot->finish == kSlotFinishActive);
    slot->finish = kSlotFinishCompleting;
    if (! tunnelIsTransparentForLine(slot->target, line))
        line->slot_storage[slot->target->chain_index] = kLineSlotRetiring;
    dispatchRevokeSlot(line, slot, kRevokeAll);

    if (! completionReady(slot))
        return; // afterInit will wake the slot.
    if (frame)
        frame->complete_on_return = true;
    else
        dispatchScheduleAction(line, slot);
}

static void completeClose(tunnel_t *self, line_t *line)
{
    line_dispatch_slot_t *slot = dispatchSlot(line, self);
    assert(completionReady(slot));
    if (! tunnelDispatchHasTime(line))
        return;
    if (slot->local_eof)
        finishSide(self, line, ! slot->finish_upstream, true, kLineFailureNone);
    else if (! slot->cancel_drain)
    {
        // An earlier Finish can win before the selected successor's Init.
        // Only a Finish actually received here can fulfill an observation.
        tunnel_t *peer = lineNeighbor(line, self, slot->finish_upstream);
        if (! peer || freshSlot(line, peer))
            settleFinish(line, self, slot->finish_upstream, slot->observed_finish);
        else
            finishSide(self, line, slot->finish_upstream, false, slot->rejected_open);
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
        requestCompletion(line, dispatchSlot(line, self), currentFrame(self, line));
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
        line_dispatch_slot_t *slot            = bindDispatchSlot(line, self);
        slot->finish                          = kSlotFinishActive;
        slot->finish_upstream                 = ! upstream;
        slot->finish_time_ms                  = getHRTimeUs() / 1000U;
        line->slot_storage[self->chain_index] = kLineSlotDeferred;
        dispatchRevokeSlot(line, slot, kRevokeOrdinary);
        if (sealEdge(line, self, upstream, true))
            finishSide(self, line, upstream, true, kLineFailureNone);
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
    line_dispatch_slot_t *slot = bindDispatchSlot(line, self);
    if (slot->input[upstream].sealed)
        return; // A received Finish already owns this endpoint.
    wloopEnterOperation();
    enterLine(line);
    if (beginClose(line))
    {
        slot->local_eof                       = true;
        line->slot_storage[self->chain_index] = kLineSlotRetiring;
        dispatchRevokeSlot(line, slot, kRevokeOrdinary);
        sealEdge(line, self, ! upstream, false);
        tunnel_dispatch_entry_t event = {
            .line = line, .start = self, .upstream = upstream, .kind = kTunnelFlowFinish, .time_us = getHRTimeUs()};
        discard                 submitFlow(&event, NULL);
    }
    leaveLine(line);
    wloopLeaveOperation(worker->loop);
}

void dispatchRunCallback(line_t *line, tunnel_t *self, TunnelCallbackFn run, void *userdata)
{
    tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    assert(run &&
           (line->is_packet_line || (lineTunnelIsAttached(line, self) && ! tunnelIsTransparentForLine(self, line))));
    if (UNLIKELY(dispatch->active || dispatch->driving))
    {
        LOGF("A protected callback cannot interrupt an active dispatch traversal");
        abortProgramNow(1);
    }
    enterLine(line);
    tunnel_dispatch_frame_t frame = {.line = line, .target = self, .callback = true};
    dispatch->active              = &frame;
    run(userdata);
    assert(dispatch->active == &frame);
    leaveFrame(dispatch, &frame);
    leaveLine(line);
}

/* The first accepted Finish owns the slot. Normal handlers never relay
 * Finish themselves. A local EOF runs the adapter's input handler but
 * reserves the Finish toward its peer instead. */
static bool deliverFinish(tunnel_dispatch_frame_t *frame, const tunnel_dispatch_entry_t *event)
{
    tunnel_t             *t    = frame->target;
    line_t               *line = frame->line;
    line_dispatch_slot_t *slot = bindDispatchSlot(line, t);
    if (slot->finish != kSlotFinishNone)
        return false;

    if (event->rejected_open != kLineFailureNone)
    {
        assert(! frame->upstream && event->sender);
        if (slot->open_role == kOpenFailureStop ||
            (slot->open_role == kOpenFailureAnswer && (frame->transparent || ! lineCanStartWork(line, t))))
        {
            dispatchFailInput(line, t, false, kLineFailureDelivery);
            return false;
        }
        slot->rejected_open = event->rejected_open;
    }

    // Registration identifies a sender. Advance only when its Finish
    // reaches this hop. A local EOF or a competing close cannot stand in.
    line_direction_t *dir = &line->directions[frame->upstream];
    if (event->sender && dir->finish_owner == event->sender)
    {
        dir->finish_owner     = t;
        slot->observed_finish = true;
    }
    frame->finishing      = true;
    slot->finish          = kSlotFinishActive;
    slot->finish_upstream = frame->upstream;
    slot->finish_time_ms  = event->time_us / 1000U;
    if (slot->transition)
    {
        // This Finish now owns cleanup, even if its handler defers.
        tunnel_dispatch_entry_t *pending = slot->transition;
        dispatchUnlinkEvent(pending, false);
        settleEvent(pending, false);
        memoryFree(pending);
    }
    if (! frame->transparent)
        line->slot_storage[t->chain_index] = kLineSlotRetiring;
    dispatchRevokeSlot(line, slot, kRevokeOrdinary);
    invokeFlow(frame, NULL);
    // The client-facing side receives only the protocol's own output and Finish.
    if (slot->open_role != kOpenFailureRelay)
        slot->rejected_open = kLineFailureNone;
    // Finish may keep an existing timer as a drain without moving its deadline.
    dispatchCancelWakes(slot, kRevokeOrdinary);
    if (tunnelDispatchHasTime(line) && slot->finish == kSlotFinishActive && (! frame->deferred || slot->cancel_drain))
        requestCompletion(line, slot, frame);
    return true;
}

static bool deliverPayload(tunnel_dispatch_frame_t *frame, const tunnel_dispatch_entry_t *event, bool charged,
                           bool *admitted)
{
    const tunnel_payload_delivery_t *grant = &event->delivery;
    if (grant->commit)
    {
        const delivery_result_t result = grant->commit(grant->context);
        if (result != kDeliveryAccept)
        {
            if (result != kDeliveryDrop)
                dispatchFailInput(frame->line, event->sender, frame->upstream, kLineFailureDelivery);
            if (charged)
            {
                dispatchInputRelease(frame->line, frame->upstream, bufferbudgetGetCost(event->payload));
                dispatchUpdateProducerLimits(frame->line, frame->upstream);
            }
            return false;
        }
    }
    if (admitted)
        *admitted = true;
    invokePayload(frame, event->payload, charged);
    return true;
}

static void afterInit(line_t *line, tunnel_t *target, tunnel_t *predecessor)
{
    // An untouched inline Init has no receiver work to refresh or report to budget observers.
    if (lineTunnelIsAttached(line, target) && dispatchSlot(line, target)->target)
    {
        dispatchUpdateInput(line, target, true);
        dispatchUpdateInput(line, target, false);
    }
    line_dispatch_slot_t *slot = dispatchSlot(line, predecessor);
    if (slot->init_held)
    {
        slot->init_held = slot->hold_uploads = false;
        dispatchUpdateInput(line, predecessor, true);
        dispatchUpdateInput(line, predecessor, false);
        if (completionReady(slot) && ! line->aborting)
            dispatchScheduleAction(line, slot);
    }
    dispatchNotify(line, true);
    dispatchNotify(line, false);
    dispatchWakeProgress(line);
}

/* A paired turn can reach an ancestor several hops later. Only the
 * synchronous part of that path still has a stack to protect. */
static bool onPairedPath(const tunnel_dispatch_frame_t *frame)
{
    return frame && (frame->forwarding_pair || frame->after_pair);
}

static bool deliver(tunnel_dispatch_entry_t *event, tunnel_dispatch_entry_t *queued, bool *admitted)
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

    // A queued event leaves the queue once, even if the handler blocks.
    // Check cursor arithmetic before transferring its charge and committing.
    const bool payload = ! packet && event->kind == kTunnelFlowPayload;
    if (valid && payload)
    {
        if (queued)
            ++line->directions[up].attempts;
        if (UNLIKELY(sbufGetLength(event->payload) > SIZE_MAX - tunnelInputBytes(t, line, up)))
        {
            dispatchFailInput(line, t, up, kLineFailureCapacity);
            valid = false;
        }
    }
    const bool charged = queued && valid && payload;
    if (queued)
        dequeueEvent(event, queued, charged);
    if (! valid)
    {
        if (init && freshSlot(line, t))
        {
            cancelEvents(line, t);
            resetDispatchSlot(dispatchSlot(line, t));
        }
        return false;
    }
    if (init)
    {
        const bool joined = lineRegisterParticipant(line, t);
        assert(joined);
        discard joined;
        dispatchFlowAttach(line, t, event->sender);
    }
    assert(packet || ! activeFrame(dispatch, line, t));
    tunnel_dispatch_frame_t frame = {.line        = line,
                                     .target      = t,
                                     .parent      = dispatch->active,
                                     .after_pair  = packet && onPairedPath(dispatch->active),
                                     .upstream    = up,
                                     .kind        = event->kind,
                                     .delivery_ms = event->delivery_ms,
                                     .transparent = tunnelIsTransparentForLine(t, line)};
    frame.time_us[up]             = event->time_us;
    dispatch->active              = &frame;
    bool delivered                = true;
    if (payload)
        delivered = deliverPayload(&frame, event, charged, admitted);
    else if (! packet && event->kind == kTunnelFlowFinish)
        delivered = deliverFinish(&frame, event);
    else
        invokeFlow(&frame, event->payload);
    leaveFrame(dispatch, &frame);
    if (init)
        afterInit(line, t, event->sender);
    return delivered;
}

/* New roots respect all runnable work on their line. A nested forward
 * may use an idle hop, without pulling another receiver's older work
 * into this traversal. A progress callback is a protected root with no direction. */
static bool canEnter(const tunnel_dispatch_entry_t *event)
{
    const tunnel_dispatch_frame_t *active = getCurrentWorker()->dispatch.active;
    line_t                        *line   = event->line;
    bool                           up     = event->upstream;
    if ((! active || active->callback || active->forwarding_pair) && line->runnable_event_count)
        return false;
    if (active && (active->line != line || active->cleaning))
        return false;
    if (active && ! active->callback && active->upstream != up && ! active->forwarding_pair)
        return false;
    const line_dispatch_slot_t *slot  = dispatchSlot(line, event->start);
    const tunnel_input_t       *input = &slot->input[up];
    if (line->is_packet_line)
        return ! input->pending;
    if (slot->transition || slot->input[0].finish || slot->input[1].finish)
        return false;
    if (event->kind == kTunnelFlowFinish)
        return ! slot->init_held && ! input->pending && slot->input[! up].pending == slot->input[! up].parked &&
               ! slot->action.next;
    if (event->kind == kTunnelFlowPayload && (inputHeld(input) || (slot->hold_uploads && up)))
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
    const bool guard = ! line->is_packet_line || onPairedPath(dispatch->active);
    const bool busy  = guard && activeFrame(dispatch, line, t) != NULL;
    if (! wait_init && ! busy && canEnter(event))
        return deliver(event, NULL, admitted) ? kTunnelPayloadInline : kTunnelPayloadRefused;

    if (! dispatchEnqueue(event))
        return kTunnelPayloadRefused;
    if (admitted)
        *admitted = true;
    if (init)
    {
        line_dispatch_slot_t *prev     = bindDispatchSlot(line, event->sender);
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
    if (! lineIsAlive(line) || ! dispatchAdmitsNormal(worker) || ! tunnelDispatchHasTime(line))
        return kTunnelPayloadRefused;
    tunnel_dispatch_entry_t event = {
        .line = line, .sender = sender, .kind = kind, .upstream = upstream, .payload = payload};
    if (packet)
    {
        event.sender       = local ? frame->target : NULL;
        event.packet_reply = payload && local && ! frame->callback && ! frame->forwarding_pair &&
                             frame->upstream != upstream && tunnelIsEnabledForLine(event.sender, line);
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
            if (! selectEdge(line, sender, start))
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
            if (slotInput(line, start, upstream)->sealed)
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
        const bool input_up = local && frame->forwarding_pair ? frame->upstream : upstream;
        event.delivery_ms   = local && frame->kind == kTunnelFlowPayload && frame->upstream == input_up
                                  ? frame->delivery_ms
                                  : wloopNowMonotonicMS(worker->loop);
        event.time_us       = local && frame->timed[input_up] ? frame->time_us[input_up] : getHRTimeUs();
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

void inputForwardAcrossPair(input_t *input, tunnel_t *peer)
{
    line_t                  *line  = input->line;
    tunnel_dispatch_frame_t *frame = dispatchWorker(line)->dispatch.active;
    assert(frame && frame->kind == kTunnelFlowPayload && input == &frame->views[frame->upstream]);
    assert(peer && peer != input->self && peer->chain == input->self->chain &&
           tunnelchainIsWorkerPacketLine(peer->chain, line));
    // The peer's physical direction selects the handler. Only this handoff
    // continues the original packet. A reply from the receiver still waits.
    frame->forwarding_pair = true;
    if (input->upstream)
        tunnelPrevDownstreamPayload(peer, line, inputTake(input));
    else
        tunnelNextUpstreamPayload(peer, line, inputTake(input));
    frame->forwarding_pair = false;
}

tunnel_payload_result_t tunnelSubmitPayload(tunnel_t *self, line_t *line, bool upstream, sbuf_t *payload,
                                            bool *admitted, const tunnel_payload_delivery_t *delivery)
{
    assert(self && ! line->is_packet_line && payload);
    assert(! delivery || (delivery->commit && delivery->settle));
    assert(! delivery || ! delivery->context_size || delivery->context);
    // Both inline entry and a rejected commit can release or reuse the
    // caller's descriptor. Its settlement context has a separate lifetime.
    const tunnel_payload_delivery_t grant = delivery ? *delivery : (tunnel_payload_delivery_t) {0};
    return dispatchSubmission(
        NULL, line, kTunnelFlowPayload, upstream, payload, self, admitted, delivery ? &grant : NULL);
}

static void serviceAction(line_t *line)
{
    line_dispatch_slot_t *slot = list_first_entry(&line->actions, line_dispatch_slot_t, action);
    tunnel_t             *t    = slot->target;
    removeAction(line, slot);
    if (slot->rejected_open != kLineFailureNone && slot->finish == kSlotFinishNone)
    {
        const line_failure_t cause = slot->rejected_open;
        retireSlot(t, line, false);
        // A cancellation can still fail the line. Otherwise check the
        // selected route one hop at a time on delivery. The answering
        // protocol may already have queued a local reply and retired.
        // Finish stops there without canceling that earlier output.
        if (! line->aborting)
            finishSide(t, line, false, true, cause);
        return;
    }
    for (unsigned up = 0; up < 2; ++up)
    {
        if (slot->input[up].discard_payloads)
        {
            slot->input[up].discard_payloads = false;
            clearInput(line, up, &slot->input[up]);
            cancelMatching(line, t, up);
            // A settlement can complete this slot's ordered close.
            if (line->aborting || ! lineTunnelIsAttached(line, t))
                return;
            dispatchApplyInputResult(t, line, up, kInputReady);
        }
    }
    if (line->aborting)
        return;

    if (slot->cancel_drain && ! slot->init_held &&
        (slot->finish != kSlotFinishNone || (! slot->input[0].runnable && ! slot->input[1].runnable)))
    {
        retireSlot(t, line, false);
        return;
    }
    if (completionReady(slot))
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
    const bool delivered = deliver(&event, queued, NULL);
    settleEvent(&event, delivered);
    return delivered ? event.cost.bytes : 0;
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
    assert(currentThreadOwnsWorker(worker->wid) && dispatchAdmitsNormal(worker));
    worker->loop->on_boundary = dispatchBoundary;
}

/* The loop admits this entire pass. A line can still abort, expire or
 * lose an eligible receiver between any two deliveries. */
static void driveNormal(void *userdata)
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
    if (queueHasEntries(&dispatch->runnable) || queueHasEntries(&dispatch->progress_ready))
    {
        if (! wloopDeferPending(&dispatch->wake) && ! wloopDefer(loop, &dispatch->wake, resumeDispatch, worker))
        {
            LOGF("Failed to schedule tunnel dispatch on a live owner loop");
            abortProgramNow(1);
        }
    }
}

/* A direct drain can already have armed the boundary while marking lines.
 * Consume it here without granting a normal turn or scheduling a wake. */
static void driveAborts(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(! dispatch->active && ! dispatch->driving);
    dispatch->driving = true;
    settleAborts(dispatch);
    dispatch->driving         = false;
    worker->loop->on_boundary = NULL;
}

static void dispatchBoundary(wloop_t *loop)
{
    worker_t *worker = tryGetCurrentWorker();
    if (UNLIKELY(! worker || worker->loop != loop))
    {
        LOGF("Tunnel callback boundary outside its owning worker");
        abortProgramNow(1);
    }
    if (dispatchAdmitsNormal(worker))
        wloopInvokeNormalCallback(loop, driveNormal, worker);
    else if (worker->dispatch.phase != kDispatchQuiesced)
        driveAborts(worker);
    if (worker->dispatch.report_failures)
        dispatchReportFailures(worker);
}

void tunnelDispatchQuiesce(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(worker->loop && ! dispatch->active && ! dispatch->driving);
    if (dispatch->phase != kDispatchRunning)
        return;
    dispatch->phase           = kDispatchQuiesced;
    worker->loop->on_boundary = NULL;
    if (dispatch->closing)
        localidletableQuiesce(dispatch->closing);
    while (queueHasEntries(&dispatch->wakes))
        tunnelWakeCancel(list_first_entry(&dispatch->wakes, tunnel_wake_t, worker_node));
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
            dispatchAbort(line, NULL, kLineFailureShutdown, kLineFailureNoDirection, 0);
    }
}

void tunnelDispatchDrain(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(worker->loop && dispatch->phase != kDispatchRunning && ! wloopDeferPending(&dispatch->wake));
    dispatch->phase = kDispatchDraining;
    wloopEnterOperation();
    if (dispatch->closing)
        localidletableDrainItems(dispatch->closing);
    // Mark every queued normal line before cleanup can open a sibling's
    // last empty gate. Recheck both queues for work created by cleanup.
    do
    {
        cancelLineQueue(&dispatch->runnable);
        cancelLineQueue(&dispatch->parked);
        driveAborts(worker);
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
    dispatchReportPacketQueues(worker);
}
