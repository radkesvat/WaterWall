#include "tunnel_dispatch.h"
#include "buffer_budget.h"
#include "line.h"
#include "loggers/internal_logger.h"
#include "tunnel_admission.h"
#include "tunnel_route_internal.h"
#include "wloop_internal.h"

/* A repeated request keeps its original place. Close wins over transparency. */
typedef enum
{
    kTransitionNone,
    kTransitionTransparent,
    kTransitionClose
} slot_transition_t;

typedef struct
{
    slot_transition_t kind;
    TunnelSlotCleanup cleanup;
} transition_request_t;

/* Normal frames share a line and direction, with one frame per receiver. */
typedef struct tunnel_dispatch_frame_s
{
    struct tunnel_dispatch_frame_s *parent;
    line_t                         *line;
    tunnel_t                       *target;
    transition_request_t            pending;
    tunnel_flow_kind_t              kind;
    bool                            upstream;
    bool                            may_forward_finish;
    bool                            transparent;
    bool                            cleaning;
    bool                            replay;
    bool                            waiting;
    bool                            snapshot;
    TunnelRouteReconcile            reconcile;
} tunnel_dispatch_frame_t;

typedef struct tunnel_dispatch_entry_s
{
    struct list_node                node; // In the worker FIFO or a gate, never both.
    line_t                         *line;
    tunnel_t                       *start;
    tunnel_t                       *sender;
    sbuf_t                         *payload;
    tunnel_payload_delivery_t       delivery;
    buffer_budget_cost_t            cost;
    uint64_t                        payload_time_ms;
    tunnel_flow_kind_t              kind;
    bool                            upstream;
    bool                            transition;   // FIFO notice. The slot owns the cleanup request.
    bool                            final_output; // Direct teardown handoff to an already attached companion.
    bool                            packet_reply;
    bool                            has_route;
    bool                            replay;
    bool                            resuming;
    TunnelRouteReconcile            reconcile;
    routing_context_t               route[]; // Only queued datagrams and packets need a copy.
} tunnel_dispatch_entry_t;

/* A gate parks the original FIFO records, including routes and reversible
 * grants. A ready gate releases one record after each feedback boundary. */
typedef struct tunnel_payload_gate_s
{
    struct list_node              inventory;
    line_t                       *line;
    tunnel_t                     *target;
    struct list_head              payloads;
    tunnel_dispatch_entry_t      *finish;
    tunnel_feedback_wait_t        wake;
    const tunnel_feedback_wait_t *pacer; // The paced receiver's wait for its own output.
    struct tunnel_payload_gate_s *seen_next;
    enum
    {
        kRouteUnseen,
        kRouteOpen,  // On the route which the current search follows.
        kRouteMoves, // This search found no refusal behind the gate.
    } route;
    bool upstream, blocked;
    bool paced; // Blocked by the receiver's own turn limit.
} tunnel_payload_gate_t;

/* The line owns one nullable pointer per slot. Only receivers with
 * deferred work or a gate need the extra storage. The cleanup request
 * survives cancellation of its FIFO notice during forced shutdown. */
typedef struct line_slot_extra_s
{
    size_t                 runnable[2];
    tunnel_payload_gate_t *gates[2];
    transition_request_t   pending;
} line_slot_extra_t;

static line_slot_extra_t **slotExtraAt(line_t *line, uint32_t index)
{
    assert(index < line->slot_count);
    line_slot_extra_t **slots = (void *) ((uint8_t *) line + lineSlotExtraOffset(line->slot_count));
    return &slots[index];
}

static line_slot_extra_t **slotExtraAddress(line_t *line, const tunnel_t *t)
{
    return slotExtraAt(line, t->chain_index);
}

static line_slot_extra_t *slotExtra(line_t *line, const tunnel_t *t)
{
    return *slotExtraAddress(line, t);
}

static line_slot_extra_t *ensureSlotExtra(line_t *line, const tunnel_t *t)
{
    line_slot_extra_t **slot = slotExtraAddress(line, t);
    if (*slot == NULL)
        *slot = memoryAllocateZero(sizeof(**slot));
    return *slot;
}

static void releaseSlotExtra(line_t *line, const tunnel_t *t)
{
    line_slot_extra_t **slot  = slotExtraAddress(line, t);
    line_slot_extra_t  *extra = *slot;
    if (extra->runnable[0] == 0 && extra->runnable[1] == 0 && extra->gates[0] == NULL && extra->gates[1] == NULL &&
        extra->pending.kind == kTransitionNone)
    {
        *slot = NULL;
        memoryFree(extra);
    }
}

static const buffer_budget_cost_t payloadLimits = {2U << 20, 8U << 20};

static buffer_budget_t *payloadBudget(line_t *line, bool upstream)
{
    if (line->payload_budgets == NULL)
    {
        line->payload_budgets = memoryAllocate(2 * sizeof(*line->payload_budgets));
        bufferbudgetInit(&line->payload_budgets[0], payloadLimits);
        bufferbudgetInit(&line->payload_budgets[1], payloadLimits);
    }
    return &line->payload_budgets[upstream];
}

static void releasePayloadBudgets(line_t *line)
{
    if (! line->payload_budgets[0].used.charge && ! line->payload_budgets[1].used.charge)
    {
        memoryFree(line->payload_budgets);
        line->payload_budgets = NULL;
    }
}

static tunnel_payload_gate_t *payloadGate(line_t *line, const tunnel_t *target, bool upstream)
{
    line_slot_extra_t *extra = slotExtra(line, target);
    return extra == NULL ? NULL : extra->gates[upstream];
}

static line_t *awaitedLine(const tunnel_feedback_wait_t *item)
{
    return item->companion != NULL ? item->companion : item->line;
}

static void markGate(tunnel_payload_gate_t *gate, tunnel_payload_gate_t **seen)
{
    assert(gate->route == kRouteUnseen);
    gate->route     = kRouteOpen;
    gate->seen_next = *seen;
    *seen           = gate;
}

static tunnel_payload_gate_t *unmarkGate(tunnel_payload_gate_t *gate)
{
    tunnel_payload_gate_t *next = gate->seen_next;
    gate->route                 = kRouteUnseen;
    gate->seen_next             = NULL;
    return next;
}

static bool endSearch(tunnel_payload_gate_t *seen, bool refused)
{
    while (seen != NULL)
        seen = unmarkGate(seen);
    return refused;
}

static bool searchPayload(line_t *line, bool upstream, tunnel_payload_gate_t **seen);

/* Paced receivers can wait for each other through several lines. Visit each
 * once. A circular route needs a Resume as well, so no Finish waits on it. */
static bool searchGate(tunnel_payload_gate_t *gate, tunnel_payload_gate_t **seen)
{
    if (! gate->blocked || ! gate->paced)
        return gate->blocked;
    if (gate->route != kRouteUnseen)
        return gate->route == kRouteOpen;
    const tunnel_feedback_wait_t *wait = gate->pacer;
    markGate(gate, seen);
    if (wait != NULL && wait->kind == kFeedbackPayload && tunnelFeedbackPending(wait) &&
        searchPayload(awaitedLine(wait), wait->upstream, seen))
        return true;
    gate->route = kRouteMoves;
    return false;
}

static bool searchPayload(line_t *line, bool upstream, tunnel_payload_gate_t **seen)
{
    for (uint32_t i = 0; i < line->slot_count; ++i)
    {
        const line_slot_extra_t *extra = *slotExtraAt(line, i);
        tunnel_payload_gate_t   *gate  = extra == NULL ? NULL : extra->gates[upstream];
        if (gate != NULL && ! list_empty(&gate->payloads) && searchGate(gate, seen))
            return true;
    }
    return false;
}

/* The receiver needs a Resume to go on, unlike one that only paces itself. */
static bool gateIsRefused(tunnel_payload_gate_t *gate)
{
    tunnel_payload_gate_t *seen    = NULL;
    const bool             refused = searchGate(gate, &seen);
    return endSearch(seen, refused);
}

/* The same for any Payload that is parked in this direction. */
static bool payloadIsRefused(line_t *line, bool upstream)
{
    tunnel_payload_gate_t *seen    = NULL;
    const bool             refused = searchPayload(line, upstream, &seen);
    return endSearch(seen, refused);
}

/* Finish waits for ready input and for a receiver that only paces itself.
 * A receiver that is still blocked, or whose own output is refused, cannot
 * wait for a future Resume during close. */
static bool gateHasReadyInput(const tunnel_payload_gate_t *gate)
{
    return ! gate->blocked && ! list_empty(&gate->payloads);
}

static bool gateHolds(tunnel_payload_gate_t *gate, tunnel_flow_kind_t kind, bool resuming)
{
    if (gate == NULL)
        return false;
    if (kind == kTunnelFlowPayload)
        return ! resuming || gate->blocked;
    if (kind != kTunnelFlowFinish)
        return false;
    if (! gate->paced)
        return gateHasReadyInput(gate);
    /* Quiesce cancels the wake which would have ended the hold. */
    return ! wloopIsQuiescing(getCurrentWorker()->loop) && ! gateIsRefused(gate);
}

static void retireGates(line_t *line, const tunnel_t *target, bool transparent);

static worker_t *dispatchWorker(const line_t *line)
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

static bool neighborAttached(tunnel_t *self, line_t *line, bool upstream)
{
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

static void disableProtocol(line_t *line, const tunnel_t *t, bool transparent)
{
    assert(t->chain_index < line->slot_count);
    assert(line->is_packet_line || lineTunnelIsAttached(line, t));
    debugAssertZeroBuf(lineGetState(line, t), t->lstate_size);
    line->slot_storage[t->chain_index] = transparent ? kLineSlotTransparent : kLineSlotRetired;
    if (line->is_packet_line)
        return;
    if (! transparent)
    {
        assert(line->participant_count != 0);
        --line->participant_count;
    }
    retireGates(line, t, transparent);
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

    /* Only the last operation on a fully retired normal line releases
     * its initial reference. Stale FIFO entries keep their own reference. */
    if (line->selected_route != NULL)
        releaseRoute(line);
    lineUnref(line);
}

static tunnel_dispatch_frame_t *activeFrame(const tunnel_dispatch_t *dispatch, const line_t *line,
                                            const tunnel_t *target)
{
    tunnel_dispatch_frame_t *frame = dispatch->active;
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

void tunnelSnapshotPayloadRoute(tunnel_t *self, line_t *line, TunnelRouteReconcile reconcile)
{
    tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    if (frame == NULL)
        return;
    frame->snapshot  = true;
    frame->reconcile = reconcile;
}

bool tunnelPayloadIsReplay(tunnel_t *self, line_t *line)
{
    const tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    return frame != NULL && frame->replay;
}

bool tunnelFrameHasQueuedReplay(tunnel_t *self, line_t *line)
{
    const tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    return frame != NULL && frame->waiting;
}

uint64_t tunnelPayloadTimeMS(tunnel_t *self, line_t *line)
{
    worker_t                      *worker = dispatchWorker(line);
    const tunnel_dispatch_entry_t *entry  = worker->dispatch.delivering;
    const tunnel_dispatch_frame_t *frame  = currentFrame(self, line);
    if (entry != NULL && entry->kind == kTunnelFlowPayload && entry->line == line && frame != NULL &&
        entry->upstream == frame->upstream)
        return entry->payload_time_ms;
    return wloopNowMonotonicMS(worker->loop);
}

static transition_request_t *queuedTransition(line_t *line, const tunnel_t *t)
{
    line_slot_extra_t *extra = slotExtra(line, t);
    return extra != NULL && extra->pending.kind != kTransitionNone ? &extra->pending : NULL;
}

static transition_request_t takeTransition(line_t *line, const tunnel_t *t)
{
    transition_request_t *pending = queuedTransition(line, t);
    if (pending == NULL)
        return (transition_request_t) {0};
    transition_request_t request = *pending;
    *pending                     = (transition_request_t) {0};
    releaseSlotExtra(line, t);
    return request;
}

static void settleTransition(tunnel_dispatch_t *dispatch, tunnel_dispatch_frame_t *frame);
static void mergePacketBypass(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *relay);

static void bypassPacket(tunnel_t *t, line_t *line)
{
    worker_t *worker = dispatchWorker(line);
    if (UNLIKELY(! line->is_packet_line))
    {
        LOGF("Only a worker packet line can bypass a tunnel");
        abortProgramNow(1);
    }
    assert(t != NULL && lineIsAlive(line) && t->prev != NULL && t->next != NULL);
    disableProtocol(line, t, false);
    mergePacketBypass(&worker->dispatch, line, t);
}

/* A normal receiver never moves. Even after protocol cleanup it remains
 * the destination of queued and future deliveries until Finish. */
static tunnel_t *resolveTarget(tunnel_t *start, const line_t *line, bool upstream)
{
    if (line->is_packet_line)
        while (! tunnelIsEnabledForLine(start, line))
            start = upstream ? start->next : start->prev;
    return start;
}

bool tunnelDispatchHasRunnableEntries(const line_t *line)
{
    discard dispatchWorker(line);
    return lineRunnableEventCount(line) != 0;
}

static bool isDatagram(const line_t *line)
{
    return (addresscontextGetTransportOffer(&line->routing_context.dest_ctx) & kAddressContextTransportUdp) != 0;
}

static bool payloadCost(const line_t *line, const sbuf_t *buf, bool snapshot, buffer_budget_cost_t *cost)
{
    *cost = bufferbudgetGetCost(buf);
    if (snapshot)
    {
        const size_t metadata = sizeof(tunnel_dispatch_entry_t) + routingcontextSnapshotCharge(&line->routing_context);
        if (cost->charge > SIZE_MAX - metadata)
            return false;
        cost->charge += metadata;
    }
    return true;
}

static bool fitsQueue(const line_t *line, bool upstream, const sbuf_t *buf, bool snapshot)
{
    buffer_budget_t probe =
        line->payload_budgets == NULL ? (buffer_budget_t) {.limits = payloadLimits} : line->payload_budgets[upstream];
    buffer_budget_cost_t cost;
    return payloadCost(line, buf, snapshot, &cost) && bufferbudgetTryAcquire(&probe, cost);
}

bool tunnelPayloadFitsQueue(const line_t *line, bool upstream, const sbuf_t *buf)
{
    discard dispatchWorker(line);
    assert(! line->is_packet_line);
    return fitsQueue(line, upstream, buf, isDatagram(line));
}

bool tunnelPayloadPending(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    return line->payload_budgets != NULL && line->payload_budgets[upstream].used.charge != 0;
}

bool tunnelPayloadShouldYield(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    assert(! line->is_packet_line);
    if (line->payload_budgets == NULL)
        return false;
    const buffer_budget_cost_t used = line->payload_budgets[upstream].used;
    return used.bytes >= kTunnelPayloadHandoffBytes || used.charge >= payloadLimits.charge / 2;
}

bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream)
{
    discard                      dispatchWorker(line);
    const tunnel_payload_gate_t *gate = payloadGate(line, self, upstream);
    return gate != NULL && (! list_empty(&gate->payloads) || gate->finish != NULL);
}

bool tunnelDispatchCanStartBatch(const line_t *line)
{
    const tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    return ! dispatch->stopping && lineIsAlive(line) && ! line->aborting && dispatch->active == NULL &&
           ! dispatch->driving && lineRunnableEventCount(line) == 0;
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
    .fnPauseU   = tunnelDefaultUpstreamPause,
    .fnPauseD   = tunnelDefaultDownstreamPause,
    .fnResumeU  = tunnelDefaultUpstreamResume,
    .fnResumeD  = tunnelDefaultDownstreamResume,
};

/* Only this delivery point reads registered flow callbacks. */
static void invokeFlow(const tunnel_dispatch_frame_t *frame, sbuf_t *buf)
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
        if (! frame->transparent || ! l->aborting)
            (upstream ? handlers->fnFinishU : handlers->fnFinishD)(t, l);
        return;
    case kTunnelFlowPayload:
        (upstream ? handlers->fnPayloadU : handlers->fnPayloadD)(t, l, buf);
        return;
    case kTunnelFlowPause:
        (upstream ? handlers->fnPauseU : handlers->fnPauseD)(t, l);
        return;
    case kTunnelFlowResume:
        (upstream ? handlers->fnResumeU : handlers->fnResumeD)(t, l);
        return;
    }
    LOGF("Unrecognized flow event");
    abortProgramNow(1);
}

static bool deliver(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream,
                    sbuf_t *payload, bool *admitted, const tunnel_payload_delivery_t *delivery, bool replay)
{
    const bool finish = ! line->is_packet_line && kind == kTunnelFlowFinish;
    tunnel_t  *target = resolveTarget(start, line, upstream);
    if (! line->is_packet_line)
    {
        if (kind == kTunnelFlowInit)
        {
            /* An earlier Finish may have retired the predecessor or this
             * receiver. A transparent predecessor still forwards here. */
            tunnel_t *prev = lineNeighbor(line, target, false);
            if (prev == NULL || ! lineTunnelIsAttached(line, prev) || ! lineRegisterParticipant(line, target))
                return false;
        }
        else if (! lineTunnelIsAttached(line, target))
        {
            /* The receiving endpoint can detach independently before its
             * terminal notice or an earlier accepted write reaches it. */
            discardPayload(line, payload);
            return false;
        }
    }

    assert(line->is_packet_line || activeFrame(dispatch, line, target) == NULL);
    tunnel_dispatch_frame_t frame = {.parent             = dispatch->active,
                                     .line               = line,
                                     .target             = target,
                                     .upstream           = upstream,
                                     .transparent        = tunnelIsTransparentForLine(target, line),
                                     .may_forward_finish = finish,
                                     .kind               = kind};
    assert(frame.parent == NULL ||
           (frame.parent->line == line && frame.parent->upstream == upstream && ! frame.parent->cleaning));
    frame.replay     = replay;
    dispatch->active = &frame;
    enterLine(line);
    if (finish)
    {
        /* An earlier received Finish already owns this cleanup. Its later
         * notification will only retire its FIFO position. */
        discard takeTransition(line, target);
        if (! frame.transparent)
            line->slot_storage[target->chain_index] = kLineSlotRetiring;
    }
    if (delivery != NULL && ! delivery->commit(delivery->context))
    {
        dispatch->active = frame.parent;
        discardPayload(line, payload);
        leaveLine(line);
        return false;
    }
    if (admitted != NULL)
        *admitted = true;
    invokeFlow(&frame, payload);
    dispatch->active = frame.parent;
    if (line->is_packet_line && ! tunnelIsEnabledForLine(target, line))
        mergePacketBypass(dispatch, line, target);
    if (finish)
        disableProtocol(line, target, false);
    leaveLine(line);
    return true;
}

/* Overflow and worker drain close admission immediately. Settle the
 * participants once after the current traversal returns. */
static void requestAbort(tunnel_dispatch_t *dispatch, line_t *line)
{
    if (line->aborting)
        return;

    lineRef(line);
    line->aborting = true;
    /* Keep the tail of the circular cleanup FIFO. */
    line_t *tail              = dispatch->aborts;
    line->dispatch_abort_next = tail == NULL ? line : tail->dispatch_abort_next;
    if (tail != NULL)
        tail->dispatch_abort_next = line;
    dispatch->aborts = line;
}

static void abortParticipant(tunnel_dispatch_t *dispatch, tunnel_t *t, line_t *line, bool upstream)
{
    if (! lineTunnelIsAttached(line, t))
        return;
    transition_request_t pending = takeTransition(line, t);
    if (pending.kind == kTransitionNone)
    {
        discard deliver(dispatch, t, line, kTunnelFlowFinish, upstream, NULL, NULL, NULL, false);
        return;
    }

    /* A participant that handed off cleanup may already have detached
     * its resource. Run its destructor instead of reentering its protocol. */
    pending.kind                  = kTransitionClose;
    tunnel_dispatch_frame_t frame = {.line = line, .target = t, .pending = pending};
    settleTransition(dispatch, &frame);
}

static void settleAbort(tunnel_dispatch_t *dispatch)
{
    line_t *tail = dispatch->aborts;
    line_t *line = tail->dispatch_abort_next;
    if (line == tail)
        dispatch->aborts = NULL;
    else
        tail->dispatch_abort_next = line->dispatch_abort_next;
    line->dispatch_abort_next = NULL;
    if (lineIsAlive(line))
    {
        /* No callback may start another send on this line. Walk upstream
         * from the creator, even across a retired gap, then finish the
         * creator downstream. Its configured prev may belong to another line. */
        enterLine(line);
        tunnel_t *owner = line->creator;
        for (tunnel_t *t = lineNeighbor(line, owner, true); t != NULL && ! freshSlot(line, t);
             t           = lineNeighbor(line, t, true))
            abortParticipant(dispatch, t, line, true);
        abortParticipant(dispatch, owner, line, false);
        leaveLine(line);
    }
    lineUnref(line);
}

/* Only packet bypass can change the indexed target. A running packet
 * callback retains its own input until it finishes forwarding. */
static tunnel_t *pendingTarget(const tunnel_dispatch_t *dispatch, const tunnel_dispatch_entry_t *entry)
{
    tunnel_t *target = entry->start;
    if (! entry->line->is_packet_line)
        return target;
    while (! tunnelIsEnabledForLine(target, entry->line))
    {
        if (activeFrame(dispatch, entry->line, target) != NULL)
            return target;
        target = entry->upstream ? target->next : target->prev;
    }
    return target;
}

/* A fresh worker or line starts zeroed. Initialize each list on first use. */
static bool queueHasEntries(const struct list_head *queue)
{
    return queue->next != NULL && ! list_empty(queue);
}

static struct list_head *queueHead(struct list_head *queue)
{
    if (queue->next == NULL)
        list_init(queue);
    return queue;
}

static void indexEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    entry->start = pendingTarget(dispatch, entry);
    ++ensureSlotExtra(entry->line, entry->start)->runnable[entry->upstream];
}

static bool hasPendingHop(line_t *line, const tunnel_t *target, bool upstream)
{
    const line_slot_extra_t *extra = slotExtra(line, target);
    return extra != NULL && extra->runnable[upstream] != 0;
}

/* Only creation and final settlement change the shared backlog reference.
 * Moving entries between a gate and the worker leaves that hold intact. */
static tunnel_dispatch_entry_t *newQueuedEntry(line_t *line, tunnel_t *start, bool snapshot)
{
    if (line->backlog_count++ == 0)
        lineRef(line);
    tunnel_dispatch_entry_t *entry = memoryAllocateZero(sizeof(*entry) + (snapshot ? sizeof(routing_context_t) : 0));
    entry->line                    = line;
    entry->start                   = start;
    entry->has_route               = snapshot;
    if (snapshot)
        *entry->route = routingcontextSnapshot(&line->routing_context);
    return entry;
}

static void appendEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    if (! entry->transition)
        indexEntry(dispatch, entry);
    list_add_tail(&entry->node, queueHead(&dispatch->runnable));
    ++dispatch->runnable_count;
    ++entry->line->runnable_event_count;
    if (entry->upstream)
        ++entry->line->runnable_upstream_count;
}

static tunnel_dispatch_entry_t *firstEntry(const tunnel_dispatch_t *dispatch)
{
    return queueHasEntries(&dispatch->runnable) ? list_first_entry(&dispatch->runnable, tunnel_dispatch_entry_t, node)
                                                : NULL;
}

/* The open end of a path is unique. An unrelated uninitialized slot
 * cannot claim a pending Init, even if its line has a backlog. */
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
        if (extra->runnable[up] == 0)
            continue;
        struct list_node *node, *prev, *output = NULL;
        list_for_each_prev_safe(node, prev, &dispatch->runnable)
        {
            tunnel_dispatch_entry_t *it = list_entry(node, tunnel_dispatch_entry_t, node);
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
            indexEntry(dispatch, it);
            if (--extra->runnable[up] == 0)
                break;
        }
        assert(extra->runnable[up] == 0);
    }
    releaseSlotExtra(line, relay);
}

/* Only the worker loop consumes queued events. Remove the head before
 * calling out so a new submission sees just the remaining backlog. */
static void unlinkHead(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    line_t *line = entry->line;
    if (! entry->transition)
    {
        line_slot_extra_t *extra = slotExtra(line, entry->start);
        assert(extra != NULL && extra->runnable[entry->upstream] != 0);
        if (--extra->runnable[entry->upstream] == 0)
            releaseSlotExtra(line, entry->start);
    }
    list_del(&entry->node);
    assert(dispatch->runnable_count != 0 && line->runnable_event_count != 0 &&
           (! entry->upstream || line->runnable_upstream_count != 0));
    --dispatch->runnable_count;
    --line->runnable_event_count;
    if (entry->upstream)
        --line->runnable_upstream_count;
    if (! line->is_packet_line && ! entry->transition && entry->kind == kTunnelFlowInit)
    {
        assert(line->pending_init == entry->start);
        line->pending_init = NULL;
    }
}

/* Queue the original payload without running any receive-side logic. Each
 * entry owns its buffer and optional route until delivery or cancellation.
 * Heap allocation fails fatally on exhaustion. */
static void parkEntry(tunnel_payload_gate_t *gate, tunnel_dispatch_entry_t *entry)
{
    if (entry->kind == kTunnelFlowFinish)
    {
        assert(gate->finish == NULL);
        gate->finish = entry;
    }
    else if (entry->resuming)
    {
        /* Reblocked after promotion but before the next worker quantum. */
        entry->resuming = false;
        list_add(&entry->node, &gate->payloads);
    }
    else
        list_add_tail(&entry->node, &gate->payloads);
}

static bool deferFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, tunnel_flow_kind_t kind,
                      bool upstream, sbuf_t *payload, const tunnel_payload_delivery_t *delivery,
                      tunnel_dispatch_frame_t *busy, bool final_output, tunnel_payload_gate_t *gate)
{
    const bool replay = payload != NULL && busy != NULL;
    const bool snapshot =
        line->is_packet_line || (payload != NULL && ((busy != NULL && busy->snapshot) || isDatagram(line)));
    buffer_budget_cost_t cost = {0};
    if (payload != NULL && ! line->is_packet_line)
    {
        buffer_budget_t *budget = payloadBudget(line, upstream);
        if (! payloadCost(line, payload, snapshot, &cost) || ! bufferbudgetTryAcquire(budget, cost))
        {
            releasePayloadBudgets(line);
            requestAbort(dispatch, line);
            discardPayload(line, payload);
            return false;
        }
    }
    tunnel_dispatch_entry_t *entry = newQueuedEntry(line, start, snapshot);
    if (replay)
    {
        busy->waiting    = true;
        entry->replay    = true;
        entry->reconcile = busy->reconcile;
    }
    entry->kind     = kind;
    entry->upstream = upstream;
    entry->payload  = payload;
    entry->cost         = cost;
    entry->final_output = final_output;
    if (payload != NULL)
    {
        const tunnel_dispatch_entry_t *input = dispatch->delivering;
        wloop_t                       *loop  = getCurrentWorker()->loop;
        if (input != NULL && input->kind == kTunnelFlowPayload && input->line == line && input->upstream == upstream)
            entry->payload_time_ms = input->payload_time_ms;
        else
            entry->payload_time_ms = wloopNowMonotonicMS(loop);
    }
    if (delivery != NULL)
        entry->delivery = *delivery;
    if (line->is_packet_line)
    {
        const tunnel_dispatch_frame_t *frame     = dispatch->active;
        const bool                     same_line = frame != NULL && frame->line == line;
        entry->sender                            = same_line ? frame->target : NULL;
        entry->packet_reply =
            payload != NULL && same_line && frame->upstream != upstream && tunnelIsEnabledForLine(entry->sender, line);
    }
    else if (kind == kTunnelFlowInit)
        line->pending_init = start;
    /* A delivery submitted before the block may still be runnable. Preserve
     * that order by moving this one at dequeue too if it has a predecessor. */
    if (gate != NULL && kind == kTunnelFlowPayload && ! hasPendingHop(line, start, upstream))
        parkEntry(gate, entry);
    else
        appendEntry(dispatch, entry);
    return true;
}

static void dispatchBoundary(wloop_t *loop);

static void wakeFeedback(tunnel_dispatch_t *dispatch, line_t *line)
{
    if (lineRunnableEventCount(line) == 0 && queueHasEntries(&line->feedback_waiters))
    {
        list_splice_tail_init(&line->feedback_waiters, queueHead(&dispatch->feedback_ready));
        getCurrentWorkerLoop()->on_boundary = dispatchBoundary;
    }
}

static line_t *waitingFor(const tunnel_feedback_wait_t *item)
{
    if (lineRunnableEventCount(item->line) != 0)
        return item->line;
    if (item->companion != NULL && lineRunnableEventCount(item->companion) != 0)
        return item->companion;

    switch (item->kind)
    {
    case kFeedbackRunnable:
        break;
    case kFeedbackPayload:
        return tunnelPayloadPending(awaitedLine(item), item->upstream) ? awaitedLine(item) : NULL;
    case kFeedbackPayloadOrRefusal:
        return tunnelPayloadPending(item->line, item->upstream) && ! payloadIsRefused(item->line, item->upstream)
                   ? item->line
                   : NULL;
    case kFeedbackReceiverPayload:
        return tunnelReceiverPayloadPending(item->receiver, item->line, item->upstream) ? item->line : NULL;
    case kFeedbackNeighborGate:
        return payloadGate(item->line, item->receiver, item->upstream) != NULL ? item->line : NULL;
    }
    return NULL;
}

static void armGate(worker_t *worker, tunnel_payload_gate_t *gate);

/* Collect the paced receivers which need the refused wait to end, and those
 * which wait for their parked input in turn. */
static void collectHeldGates(const tunnel_feedback_wait_t *item, tunnel_payload_gate_t **held)
{
    line_t *line = item->line;
    for (uint32_t i = 0; i < line->slot_count; ++i)
    {
        const line_slot_extra_t *extra = *slotExtraAt(line, i);
        for (unsigned up = 0; extra != NULL && up < 2; ++up)
        {
            tunnel_payload_gate_t *gate = extra->gates[up];
            if (gate == NULL || ! gate->paced || gate->pacer != item || gate->route != kRouteUnseen)
                continue;
            markGate(gate, held);
            if (list_empty(&gate->payloads) || ! queueHasEntries(&line->feedback_waiters))
                continue;
            struct list_node *node;
            list_for_each(node, &line->feedback_waiters)
            {
                const tunnel_feedback_wait_t *waiter = list_entry(node, tunnel_feedback_wait_t, node);
                if (waiter->kind == kFeedbackPayload && awaitedLine(waiter) == line && waiter->upstream == up)
                    collectHeldGates(waiter, held);
            }
        }
    }
}

/* A closing producer on this line no longer has to wait for the receiver. */
static void wakeRefusedProducers(worker_t *worker, line_t *line, bool upstream)
{
    if (! queueHasEntries(&line->feedback_waiters))
        return;
    struct list_node *node, *next;
    list_for_each_safe(node, next, &line->feedback_waiters)
    {
        const tunnel_feedback_wait_t *waiter = list_entry(node, tunnel_feedback_wait_t, node);
        if (waiter->kind != kFeedbackPayloadOrRefusal || waiter->upstream != upstream)
            continue;
        list_move_tail(node, queueHead(&worker->dispatch.feedback_ready));
        worker->loop->on_boundary = dispatchBoundary;
    }
}

/* A Finish may already wait behind the paced receiver that filed this wait.
 * Let it proceed once a refusal, not a turn limit, holds that receiver. */
static void releaseRefusedFinish(worker_t *worker, const tunnel_feedback_wait_t *item)
{
    if (item == NULL || item->kind != kFeedbackPayload || ! tunnelFeedbackPending(item) ||
        ! payloadIsRefused(awaitedLine(item), item->upstream))
        return;
    tunnel_payload_gate_t *held = NULL;
    collectHeldGates(item, &held);
    while (held != NULL)
    {
        tunnel_payload_gate_t *gate = held;
        held                        = unmarkGate(gate);
        if (! list_empty(&gate->payloads))
            wakeRefusedProducers(worker, gate->line, gate->upstream);
        if (gate->finish != NULL)
            armGate(worker, gate);
    }
}

/* Wait on one backlog at a time. Reconsider both lines at delivery. */
static void scheduleFeedback(worker_t *worker, tunnel_feedback_wait_t *item)
{
    line_t *pending = waitingFor(item);
    if (pending != NULL)
    {
        list_add_tail(&item->node, queueHead(&pending->feedback_waiters));
        releaseRefusedFinish(worker, item);
    }
    else
    {
        list_add_tail(&item->node, queueHead(&worker->dispatch.feedback_ready));
        worker->loop->on_boundary = dispatchBoundary;
    }
}

static line_t *unlinkFeedback(tunnel_feedback_wait_t *item)
{
    line_t   *line   = item->line;
    worker_t *worker = dispatchWorker(line);
    list_del(&item->node);
    if (item->first_decision)
    {
        assert(line->has_decision);
        if (queueHasEntries(&line->later_decisions))
        {
            tunnel_feedback_wait_t *next = list_first_entry(&line->later_decisions, tunnel_feedback_wait_t, node);
            list_del(&next->node);
            next->first_decision = true;
            scheduleFeedback(worker, next);
        }
        else
            line->has_decision = false;
    }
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

static void cancelFeedbackQueue(struct list_head *queue)
{
    while (queueHasEntries(queue))
    {
        /* Cancel successors here too. Removing the first must not schedule
         * another decision on a queue that quiescence already visited. */
        tunnel_feedback_wait_t *item = list_first_entry(queue, tunnel_feedback_wait_t, node);
        if (item->first_decision && queueHasEntries(&item->line->later_decisions))
            list_splice_init(&item->line->later_decisions, queue);
        tunnelCancelFeedback(item);
    }
}

/* Compare the decision independently of the current queue links. */
static bool sameFeedbackRequest(const tunnel_feedback_wait_t *a, const tunnel_feedback_wait_t *b)
{
    return a->line == b->line && a->companion == b->companion && a->receiver == b->receiver && a->kind == b->kind &&
           a->upstream == b->upstream && a->run == b->run && a->userdata == b->userdata;
}

static bool afterFeedback(tunnel_feedback_wait_t *item, tunnel_feedback_wait_t request)
{
    assert(item != NULL && request.run != NULL);
    line_t            *line      = request.line;
    line_t            *companion = request.companion;
    worker_t          *worker   = dispatchWorker(line);
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    wloop_t           *loop     = worker->loop;
    if (dispatch->stopping || wloopIsQuiescing(loop) || ! lineIsAlive(line) || line->aborting)
        return false;
    if (companion != NULL && (dispatchWorker(companion) != worker || ! lineIsAlive(companion) || companion->aborting))
        return false;
    if (tunnelFeedbackPending(item))
        return sameFeedbackRequest(item, &request);

    lineRef(line);
    if (companion != NULL)
        lineRef(companion);
    *item = request;
    if (item->kind == kFeedbackRunnable)
    {
        /* Only the first decision competes for delivery, even while it
         * waits on a companion. Later decisions use their link here. */
        if (line->has_decision)
        {
            list_add_tail(&item->node, queueHead(&line->later_decisions));
            return true;
        }
        line->has_decision   = true;
        item->first_decision = true;
    }
    scheduleFeedback(worker, item);
    if (dispatch->active == NULL && ! dispatch->driving)
        wloopRequestBoundary(loop);
    return true;
}

bool tunnelAfterLinkedFeedback(line_t *line, line_t *companion, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                               void *userdata)
{
    return afterFeedback(
        item,
        (tunnel_feedback_wait_t) {
            .line = line, .companion = companion, .kind = kFeedbackRunnable, .run = run, .userdata = userdata});
}

bool tunnelAfterReceiverPayload(tunnel_t *self, line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                TunnelFeedbackFn run, void *userdata)
{
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line     = line,
                                                   .receiver = self,
                                                   .kind = self != NULL ? kFeedbackReceiverPayload : kFeedbackPayload,
                                                   .upstream = upstream,
                                                   .run      = run,
                                                   .userdata = userdata});
}

bool tunnelAfterPayload(line_t *line, bool upstream, tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata)
{
    return tunnelAfterReceiverPayload(NULL, line, upstream, item, run, userdata);
}

bool tunnelAfterPayloadOrRefusal(line_t *line, bool upstream, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                                 void *userdata)
{
    return afterFeedback(
        item,
        (tunnel_feedback_wait_t) {
            .line = line, .kind = kFeedbackPayloadOrRefusal, .upstream = upstream, .run = run, .userdata = userdata});
}

bool tunnelAfterLinkedPayload(line_t *source, line_t *destination, bool upstream, tunnel_feedback_wait_t *item,
                              TunnelFeedbackFn run, void *userdata)
{
    /* A reader selecting a replacement backend may have only source
     * feedback left. Its own parked input can depend on this callback. */
    if (destination == NULL)
        return tunnelAfterFeedback(source, item, run, userdata);
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line      = source,
                                                   .companion = destination,
                                                   .kind      = kFeedbackPayload,
                                                   .upstream  = upstream,
                                                   .run       = run,
                                                   .userdata  = userdata});
}

bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream)
{
    if (! lineIsAlive(line) || line->aborting)
        return false;
    discard                      dispatchWorker(line);
    tunnel_t                    *target = lineNeighbor(line, self, upstream);
    const tunnel_payload_gate_t *gate   = target != NULL ? payloadGate(line, target, upstream) : NULL;
    if (gate == NULL || gate->blocked)
        return gate != NULL;
    /* A live writer waits for the earlier replay to drain. A received
     * Finish has one final opportunity to append to the ready FIFO. */
    const tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    return frame == NULL || frame->kind != kTunnelFlowFinish;
}

bool tunnelNeighborPayloadRefused(tunnel_t *self, line_t *line, bool upstream)
{
    if (! lineIsAlive(line) || line->aborting)
        return false;
    discard                dispatchWorker(line);
    tunnel_t              *target = lineNeighbor(line, self, upstream);
    tunnel_payload_gate_t *gate   = target != NULL ? payloadGate(line, target, upstream) : NULL;
    return (gate != NULL && gateIsRefused(gate)) || payloadIsRefused(line, upstream);
}

bool tunnelAfterNeighborGateClears(tunnel_t *self, line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                   TunnelFeedbackFn run, void *userdata)
{
    if (! lineCanStartWork(line, self))
        return false;
    discard   dispatchWorker(line);
    tunnel_t *target = lineNeighbor(line, self, upstream);
    return target != NULL && afterFeedback(item,
                                           (tunnel_feedback_wait_t) {.line     = line,
                                                                     .receiver = target,
                                                                     .kind     = kFeedbackNeighborGate,
                                                                     .upstream = upstream,
                                                                     .run      = run,
                                                                     .userdata = userdata});
}

static void runFeedback(tunnel_dispatch_t *dispatch)
{
    tunnel_feedback_wait_t *item    = list_first_entry(&dispatch->feedback_ready, tunnel_feedback_wait_t, node);
    line_t            *pending = waitingFor(item);
    if (pending != NULL)
    {
        list_move_tail(&item->node, queueHead(&pending->feedback_waiters));
        releaseRefusedFinish(getCurrentWorker(), item);
        return;
    }
    TunnelFeedbackFn run       = item->run;
    void            *userdata  = item->userdata;
    line_t          *companion = item->companion;
    line_t          *line      = unlinkFeedback(item);
    if (lineIsAlive(line) && ! line->aborting)
        run(userdata);
    if (companion != NULL)
        lineUnref(companion);
    lineUnref(line);
}

static void releaseGate(tunnel_payload_gate_t *gate)
{
    line_t *line = gate->line;
    assert(list_empty(&gate->payloads) && gate->finish == NULL);
    tunnelCancelFeedback(&gate->wake);
    list_del(&gate->inventory);
    slotExtra(line, gate->target)->gates[gate->upstream] = NULL;
    releaseSlotExtra(line, gate->target);
    memoryFree(gate);
    wakeFeedback(&dispatchWorker(line)->dispatch, line);
}

/* Preserve the shared backlog reference and original charge in transit.
 * A detached gate returns stale entries to ordinary cancellation, where
 * settlement is safe even if it initiates a close of its own. */
static void makeRunnable(tunnel_dispatch_t *dispatch, tunnel_payload_gate_t *gate, bool finish)
{
    tunnel_dispatch_entry_t *entry;
    if (finish)
    {
        entry        = gate->finish;
        gate->finish = NULL;
    }
    else
    {
        entry = list_first_entry(&gate->payloads, tunnel_dispatch_entry_t, node);
        list_del(&entry->node);
        entry->resuming = true;
    }
    appendEntry(dispatch, entry);
}

static void resumePayload(void *userdata)
{
    tunnel_payload_gate_t *gate   = userdata;
    worker_t              *worker = dispatchWorker(gate->line);
    assert(! tunnelDispatchHasRunnableEntries(gate->line));
    if (gateHasReadyInput(gate))
    {
        makeRunnable(&worker->dispatch, gate, false);
        /* Even the last callback can receive more input before its Pause. */
        armGate(worker, gate);
        return;
    }
    if (gate->finish != NULL)
        makeRunnable(&worker->dispatch, gate, true);
    if (! gate->blocked)
        releaseGate(gate);
}

static void armGate(worker_t *worker, tunnel_payload_gate_t *gate)
{
    if (worker->dispatch.stopping || gate->line->aborting || tunnelFeedbackPending(&gate->wake))
        return;
    /* A blocked producer's earlier linked decision must never delay the
     * very replay it is waiting for. Park independently of decision order. */
    lineRef(gate->line);
    gate->wake = (tunnel_feedback_wait_t) {
        .line = gate->line, .kind = kFeedbackRunnable, .run = resumePayload, .userdata = gate};
    scheduleFeedback(worker, &gate->wake);
}

static void openGate(worker_t *worker, tunnel_payload_gate_t *gate)
{
    gate->blocked = false;
    gate->paced   = false;
    gate->pacer   = NULL;
    if (list_empty(&gate->payloads) && gate->finish == NULL &&
        ! hasPendingHop(gate->line, gate->target, gate->upstream))
        releaseGate(gate);
    else
        armGate(worker, gate);
}

static void retireGates(line_t *line, const tunnel_t *target, bool transparent)
{
    worker_t *worker = dispatchWorker(line);
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_payload_gate_t *gate = payloadGate(line, target, up);
        if (gate == NULL)
            continue;
        if (transparent)
        {
            openGate(worker, gate);
            continue;
        }
        while (! list_empty(&gate->payloads))
            makeRunnable(&worker->dispatch, gate, false);
        if (gate->finish != NULL)
            makeRunnable(&worker->dispatch, gate, true);
        releaseGate(gate);
    }
}

static void setPayloadGate(tunnel_t *self, line_t *line, bool upstream, bool block, bool paced,
                           const tunnel_feedback_wait_t *pacer)
{
    worker_t          *worker   = dispatchWorker(line);
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    if (UNLIKELY(line->is_packet_line))
    {
        LOGF("A shared worker packet line cannot block Payload delivery");
        abortProgramNow(1);
    }
    assert(lineTunnelIsAttached(line, self) && tunnelIsEnabledForLine(self, line));
    /* A private helper can notify its owner of readiness in its own
     * frame. The owner can unblock there without entering another slot. */
    assert(dispatch->active == NULL || dispatch->active->target == self ||
           (! block && dispatch->active->line == line && lineCanStartWork(line, self)));
    tunnel_payload_gate_t *gate = payloadGate(line, self, upstream);
    if (block)
    {
        if (gate == NULL)
        {
            gate           = memoryAllocateZero(sizeof(*gate));
            gate->line     = line;
            gate->target   = self;
            gate->upstream = upstream;
            list_init(&gate->payloads);
            ensureSlotExtra(line, self)->gates[upstream] = gate;
            list_add_tail(&gate->inventory, queueHead(&dispatch->gates));
        }
        gate->blocked = true;
        gate->paced   = paced;
        gate->pacer   = pacer;
        if (gate->finish == NULL || paced)
            tunnelCancelFeedback(&gate->wake);
        else
            armGate(worker, gate);
        /* A sender may have been waiting while this receiver only paced itself. */
        if (! paced)
            wakeFeedback(dispatch, line);
        else
            releaseRefusedFinish(worker, pacer);
    }
    else if (gate != NULL)
        openGate(worker, gate);
    /* A helper outside any delivery still owes its released work a turn. */
    if (gate != NULL && ! paced && dispatch->active == NULL && ! dispatch->driving)
        wloopRequestBoundary(worker->loop);
}

static void blockPayload(tunnel_t *self, line_t *line, bool upstream, bool block)
{
    setPayloadGate(self, line, upstream, block, false, NULL);
}

void tunnelPacePayload(tunnel_t *self, line_t *line, bool upstream, const tunnel_feedback_wait_t *wait)
{
    setPayloadGate(self, line, upstream, true, true, wait);
}

static void settleEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    assert(entry == firstEntry(dispatch) && dispatch->active == NULL);
    line_t *line = entry->line;
    unlinkHead(dispatch, entry);

    if (dispatch->stopping && lineIsAlive(line) && ! line->is_packet_line)
        requestAbort(dispatch, line);

    const bool deliverable = ! dispatch->stopping && lineIsAlive(line) && ! line->aborting &&
                             (! entry->packet_reply || tunnelIsEnabledForLine(entry->sender, line));
    if (deliverable && ! entry->transition)
    {
        tunnel_payload_gate_t *gate = payloadGate(line, entry->start, entry->upstream);
        if (gateHolds(gate, entry->kind, entry->resuming))
        {
            parkEntry(gate, entry);
            wakeFeedback(dispatch, line);
            return;
        }
    }
    if (entry->payload != NULL && ! line->is_packet_line)
    {
        bufferbudgetRelease(&line->payload_budgets[entry->upstream], entry->cost);
        releasePayloadBudgets(line);
    }
    dispatch->delivering = entry;
    /* Keep the FIFO reference through the final delivery and settlement.
     * A callback starting a new backlog takes a separate hold in newQueuedEntry. */
    assert(line->backlog_count != 0);
    const bool                       release_line = --line->backlog_count == 0;
    const tunnel_payload_delivery_t *delivery  = entry->delivery.commit == NULL ? NULL : &entry->delivery;
    bool                             delivered = false;
    if (entry->transition)
    {
        /* During forced cleanup the abort walk takes the request, even
         * when its FIFO notification has already been removed. */
        if (deliverable)
        {
            tunnel_dispatch_frame_t frame = {
                .line = line, .target = entry->start, .pending = takeTransition(line, entry->start)};
            if (frame.pending.kind != kTransitionNone)
                settleTransition(dispatch, &frame);
        }
    }
    else if (! deliverable)
        discardPayload(line, entry->payload);
    else
    {
        routing_context_t saved = {0};
        if (entry->has_route)
        {
            /* The callback may replace either name or forward to another queue. */
            saved = line->routing_context;
            if (entry->reconcile != NULL)
                entry->reconcile(entry->route, &saved);
            line->routing_context = *entry->route;
        }
        delivered = deliver(
            dispatch, entry->start, line, entry->kind, entry->upstream, entry->payload, NULL, delivery, entry->replay);
        if (entry->has_route)
        {
            *entry->route         = line->routing_context;
            line->routing_context = saved;
        }
    }
    if (delivery != NULL)
        delivery->settle(delivery->context, delivered);
    if (entry->has_route)
        routingcontextReset(entry->route);
    dispatch->delivering = NULL;
    memoryFree(entry);
    wakeFeedback(dispatch, line);
    if (release_line)
        lineUnref(line);
}

/* A fairness wake only makes the next pass eligible. The loop invokes the
 * hook after this callback has returned, with the original worker authority. */
static void resumeDispatch(void *userdata)
{
    worker_t *worker = userdata;
    assert(currentThreadOwnsWorker(worker->wid) && ! worker->dispatch.stopping);
    worker->loop->on_boundary = dispatchBoundary;
}

/* Exclusive teardown handles late rejections and final output, leaving
 * ordinary entries in place for coordinated cancellation. */
static bool canSettleNext(const tunnel_dispatch_t *dispatch, bool cleanup)
{
    if (dispatch->aborts != NULL)
        return true;
    const tunnel_dispatch_entry_t *next = firstEntry(dispatch);
    if (next == NULL)
        return false;
    return ! cleanup || next->transition || next->final_output ||
           (! next->line->is_packet_line && next->kind == kTunnelFlowFinish);
}

static void drive(void *userdata)
{
    worker_t          *worker   = userdata;
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    wloop_t           *loop     = worker->loop;
    assert(currentThreadOwnsWorker(worker->wid) && dispatch->active == NULL && ! dispatch->driving);
    const bool cleanup = wloopIsQuiescing(loop) && ! dispatch->stopping;
    /* A fresh root may decide for a quiet line while the FIFO awaits its wake. */
    size_t backlog = 0, remaining = 0;
    if (! wloopDeferPending(&dispatch->wake))
    {
        backlog                 = dispatch->resume_budget;
        remaining               = max(backlog, (size_t) kTunnelDispatchQuantum) - backlog;
        dispatch->resume_budget = 0;
    }
    unsigned decisions = kTunnelDispatchQuantum;
    size_t   bytes     = 0;
    for (;;)
    {
        dispatch->driving = true;
        while ((dispatch->stopping || backlog != 0 || remaining != 0) && canSettleNext(dispatch, cleanup))
        {
            const bool resumed = backlog != 0;
            if (resumed)
                --backlog;
            else if (! dispatch->stopping)
                --remaining;
            if (dispatch->aborts != NULL)
            {
                settleAbort(dispatch);
                continue;
            }
            tunnel_dispatch_entry_t *entry = firstEntry(dispatch);
            if (! resumed)
                bytes += entry->cost.bytes;
            settleEntry(dispatch, entry);
            if (bytes >= 2U * kTunnelPayloadHandoffBytes)
                remaining = 0;
        }
        dispatch->driving = false;
        /* A decision is an independent producer, so CanStartBatch must be
         * usable here. Its own submissions share this pass's remaining quota. */
        if (dispatch->stopping || cleanup || decisions == 0 || ! queueHasEntries(&dispatch->feedback_ready))
            break;
        --decisions;
        runFeedback(dispatch);
    }
    loop->on_boundary = NULL;
    if (! dispatch->stopping && ! cleanup &&
        (queueHasEntries(&dispatch->runnable) || dispatch->aborts != NULL ||
         queueHasEntries(&dispatch->feedback_ready)))
    {
        if (wloopDeferPending(&dispatch->wake))
            return;
        /* The next turn finishes this suffix regardless of its size in bytes.
         * The service rate then follows the arrival rate. A fixed quantum below
         * that rate leaves a growing backlog that ends in overflow. */
        dispatch->resume_budget = min(dispatch->runnable_count, (size_t) kTunnelDispatchResumeLimit);
        if (! wloopDefer(loop, &dispatch->wake, resumeDispatch, worker))
            dispatch->stopping = true;
    }
}

/* New roots respect the whole line's backlog. A normal forward may
 * enter only an idle receiver. Return the matching frame even with a
 * backlog so the queued payload retains its receiver's routing context. */
static bool canEnter(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, bool upstream, bool finish,
                     tunnel_dispatch_frame_t **busy)
{
    const tunnel_dispatch_frame_t *frame = dispatch->active;
    if (frame == NULL)
        return lineRunnableEventCount(line) == 0;
    if (frame->line != line || frame->upstream != upstream || frame->cleaning)
        return false;

    /* Check every normal receiver, including transparent defaults, before
     * the empty-FIFO fast path. An upstream Finish must also wait for
     * older work that can still extend the path through Init. */
    if (! line->is_packet_line)
        *busy = activeFrame(dispatch, line, start);
    if (*busy != NULL || (finish && upstream && line->runnable_upstream_count != 0))
        return false;

    if (lineRunnableEventCount(line) == 0)
        return true;
    /* A queued handoff at this receiver orders both directions. An older
     * input at its neighbor can produce a new forward after the request. */
    const line_slot_extra_t *extra = slotExtra(line, resolveTarget(start, line, upstream));
    return extra == NULL || (extra->pending.kind == kTransitionNone && extra->runnable[upstream] == 0);
}

bool tunnelNeighborPayloadFits(tunnel_t *self, line_t *line, bool upstream, const sbuf_t *buf)
{
    assert(! line->is_packet_line);
    tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    if (! lineIsAlive(line) || line->aborting)
        return false;
    tunnel_t *target = lineNeighbor(line, self, upstream);
    if (target == NULL)
        return false;
    tunnel_dispatch_frame_t *busy = NULL;
    if (lineTunnelIsAttached(line, target) && canEnter(dispatch, target, line, upstream, false, &busy) &&
        payloadGate(line, target, upstream) == NULL)
        return true;
    return fitsQueue(line, upstream, buf, isDatagram(line) || (busy != NULL && busy->snapshot));
}

/* An admitted Payload or a Finish that has yet to be forwarded can
 * supply final output in its own direction. Cleanup cannot send. */
static bool frameAllowsFinalPayload(const tunnel_dispatch_frame_t *frame, tunnel_flow_kind_t kind, bool upstream)
{
    return kind == kTunnelFlowPayload && ! frame->cleaning && frame->upstream == upstream &&
           (frame->kind == kTunnelFlowPayload || frame->may_forward_finish);
}

static tunnel_payload_result_t submitFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line,
                                          tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload, bool *admitted,
                                          const tunnel_payload_delivery_t *delivery)
{
    /* A retired receiver can never rejoin. For a fresh slot only a valid
     * pending Init permits Payload, and that Init must run first. */
    const bool finish    = kind == kTunnelFlowFinish && ! line->is_packet_line;
    const bool wait_init = kind == kTunnelFlowPayload && ! line->is_packet_line && ! lineTunnelIsAttached(line, start);
    if ((finish && ! lineTunnelIsAttached(line, start)) || (wait_init && ! awaitsInit(line, start)))
    {
        discardPayload(line, payload);
        return kTunnelPayloadRefused;
    }

    tunnel_dispatch_frame_t *busy = NULL;
    tunnel_payload_gate_t   *gate = payloadGate(line, start, upstream);
    /* Even a gated handoff needs the busy frame for its route snapshot. */
    if (! wait_init && canEnter(dispatch, start, line, upstream, finish, &busy) && ! gateHolds(gate, kind, false))
    {
        const bool delivered = deliver(dispatch, start, line, kind, upstream, payload, admitted, delivery, false);
        return delivered ? kTunnelPayloadInline : kTunnelPayloadRefused;
    }

    /* During exclusive cleanup an attached companion can still receive
     * final bytes after the active line unwinds. A fresh Init or reversal
     * would have no service turn. A stop request alone does not close admission. */
    const bool final_output = ! finish && ! dispatch->stopping && wloopIsQuiescing(getCurrentWorker()->loop);
    const tunnel_dispatch_frame_t *frame = dispatch->active;
    if (final_output && (wait_init || line->is_packet_line || frame == NULL || frame->line == line ||
                         ! frameAllowsFinalPayload(frame, kind, upstream)))
    {
        discardPayload(line, payload);
        return kTunnelPayloadRefused;
    }
    if (! deferFlow(dispatch, start, line, kind, upstream, payload, delivery, busy, final_output, gate))
        return kTunnelPayloadRefused;
    if (admitted != NULL)
        *admitted = true;
    return kTunnelPayloadQueued;
}

static void dispatchBoundary(wloop_t *loop)
{
    worker_t *worker = tryGetCurrentWorker();
    if (UNLIKELY(worker == NULL || worker->loop != loop))
    {
        LOGF("Tunnel callback boundary outside its owning worker");
        abortProgramNow(1);
    }
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    if (dispatch->stopping)
    {
        // Quiescence keeps the FIFO for the coordinated worker drain.
        if (dispatch->draining)
            drive(worker);
        return;
    }
    if (wloopIsQuiescing(loop))
        drive(worker); // Only ordered cleanup, without granting normal authority.
    else
        wloopInvokeNormalCallback(loop, drive, worker);
}

static void leaveDispatch(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    wloop_t           *loop     = worker->loop;
    assert(dispatch->active == NULL);
    if (! dispatch->driving &&
        (((queueHasEntries(&dispatch->runnable) || dispatch->aborts != NULL) && ! wloopDeferPending(&dispatch->wake)) ||
         queueHasEntries(&dispatch->feedback_ready)))
    {
        loop->on_boundary = dispatchBoundary;
    }
    wloopLeaveOperation(loop);
}

static void finishSide(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line, bool upstream)
{
    tunnel_t *target = lineNeighbor(line, self, upstream);
    if (target != NULL)
        discard submitFlow(dispatch, target, line, kTunnelFlowFinish, upstream, NULL, NULL, NULL);
}

/* Cleanup may call out, including from an independent root without a
 * flow frame. Publish a guard for that interval. Restore the real direction
 * before sending Finish, so an idle line can still close synchronously. */
static void settleTransition(tunnel_dispatch_t *dispatch, tunnel_dispatch_frame_t *frame)
{
    tunnel_dispatch_frame_t *saved = dispatch->active;
    line_t                  *line  = frame->line;
    tunnel_t                *self  = frame->target;
    assert(saved == NULL || saved == frame);
    assert(lineTunnelIsAttached(line, self) && tunnelIsEnabledForLine(self, line));
    enterLine(line);
    dispatch->active         = frame;
    frame->cleaning          = true;
    if (frame->pending.cleanup != NULL)
        frame->pending.cleanup(self, line);
    frame->cleaning  = false;
    dispatch->active = saved;

    /* A close requested during cleanup still wins without a second
     * destructor. Already accepted output keeps its receiver and order. */
    const bool close = frame->pending.kind == kTransitionClose;
    frame->pending   = (transition_request_t) {0};
    if (close)
    {
        disableProtocol(line, self, false);
        if (! line->aborting)
            finishSide(dispatch, self, line, true);
        if (! line->aborting)
            finishSide(dispatch, self, line, false);
    }
    else
        disableProtocol(line, self, true);
    leaveLine(line);
}

/* The cleanup obligation survives cancellation of its FIFO entry at drain. */
static void deferTransition(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line, transition_request_t request)
{
    ensureSlotExtra(line, self)->pending = request;
    if (line->aborting || dispatch->stopping)
    {
        requestAbort(dispatch, line);
        return;
    }

    tunnel_dispatch_entry_t *entry = newQueuedEntry(line, self, false);
    entry->transition              = true;
    appendEntry(dispatch, entry);
}

static bool canMakeTransparent(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line)
{
    if (self == line->creator || self->next == NULL || lineNeighbor(line, self, false) == NULL)
        return false;
    tunnel_t *next = lineNeighbor(line, self, true);
    if (next != NULL)
        return next == self->next;

    /* A final upstream batch can complete a delayed gate after quiescence
     * refused the next Init. Release the gate's state without extending
     * the selected path. Its incoming Finish will stop at this relay. */
    const tunnel_dispatch_frame_t *frame = dispatch->active;
    return dispatch->stopping && frame != NULL && frame->line == line && frame->kind == kTunnelFlowPayload &&
           frame->upstream && freshSlot(line, self->next);
}

static void requestTransition(tunnel_t *self, line_t *line, TunnelSlotCleanup cleanup, slot_transition_t request)
{
    worker_t                *worker   = dispatchWorker(line);
    tunnel_dispatch_t       *dispatch = &worker->dispatch;
    tunnel_dispatch_frame_t *active   = dispatch->active;
    /* A library can complete another owner's work inside this frame. That
     * owner's request on its own line joins the FIFO below. */
    if (UNLIKELY(line->is_packet_line || line->creator == NULL ||
                 (active != NULL && active->line == line && active->target != self)))
    {
        LOGF("A tunnel can retire only its own slot on a managed normal line");
        abortProgramNow(1);
    }
    if (UNLIKELY(request == kTransitionTransparent && ! canMakeTransparent(dispatch, self, line)))
    {
        LOGF("Only a middle relay can become transparent");
        abortProgramNow(1);
    }
    if (! lineTunnelIsAttached(line, self) || ! tunnelIsEnabledForLine(self, line))
        return;

    line->slot_storage[self->chain_index] = kLineSlotRetiring;
    transition_request_t  action = {.kind = request, .cleanup = cleanup};
    transition_request_t *queued          = queuedTransition(line, self);
    if (queued != NULL)
    {
        if (request > queued->kind)
            *queued = action;
        return;
    }
    if (active != NULL && active->line != line)
    {
        deferTransition(dispatch, self, line, action);
        return;
    }

    tunnel_dispatch_frame_t  local = {.line = line, .target = self};
    tunnel_dispatch_frame_t *frame = active == NULL ? &local : active;
    if (UNLIKELY(frame->kind == kTunnelFlowFinish))
    {
        LOGF("A received Finish retires its own slot on return");
        abortProgramNow(1);
    }

    if (request > frame->pending.kind)
        frame->pending = action;
    if (frame->cleaning)
        return;

    if (active == NULL)
        wloopEnterOperation();
    settleTransition(dispatch, frame);
    if (active == NULL)
        leaveDispatch(worker);
}

static void closeFrom(tunnel_t *self, line_t *line, TunnelSlotCleanup cleanup)
{
    requestTransition(self, line, cleanup, kTransitionClose);
}

static void makeTransparent(tunnel_t *self, line_t *line, TunnelSlotCleanup cleanup)
{
    requestTransition(self, line, cleanup, kTransitionTransparent);
}

static bool senderCanSubmit(const tunnel_dispatch_t *dispatch, const line_t *line, const tunnel_t *sender,
                            tunnel_flow_kind_t kind, bool upstream)
{
    const tunnel_dispatch_frame_t *frame    = dispatch->active;
    const bool                     in_frame = frame != NULL && frame->line == line;
    const bool                     local    = in_frame && ! line->is_packet_line;

    /* An independent sender needs its own slot. A target-only call
     * outside a frame can hold an allocation after logical death. */
    if (! line->is_packet_line && sender != NULL && (! local || sender != frame->target))
    {
        if (! lineCanStartWork(line, sender))
            return false;
    }
    else if (line->aborting || (! in_frame && ! lineIsAlive(line)))
        return false;

    /* The running handler can complete its batch despite a companion's
     * close request. Only the defaults may emit from a transparent slot. */
    if (local && (frame->cleaning || (! frame->transparent && ! tunnelIsEnabledForLine(frame->target, line))))
        return false;
    if (dispatch->stopping || (local && frame->kind == kTunnelFlowFinish))
        return kind == kTunnelFlowFinish || (local && frameAllowsFinalPayload(frame, kind, upstream));
    return true;
}

static tunnel_payload_result_t dispatchDirectional(worker_t *worker, tunnel_t *start, line_t *line,
                                                   tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                                                   tunnel_t *sender, bool *admitted,
                                                   const tunnel_payload_delivery_t *delivery)
{
    if (! line->is_packet_line)
    {
        if (UNLIKELY(line->creator == NULL))
        {
            LOGF("Flow event on a normal line with no registered creator");
            abortProgramNow(1);
        }
        /* A mixed tunnel can register both packet callbacks. Reject a
         * reversed normal lifecycle event before it can enter the FIFO. */
        if (UNLIKELY(upstream ? kind == kTunnelFlowEst : kind == kTunnelFlowInit))
        {
            LOGF("%s is only valid on a packet line", upstream ? "Upstream Est" : "Downstream Init");
            abortProgramNow(1);
        }
    }
    tunnel_dispatch_t       *dispatch = &worker->dispatch;
    tunnel_dispatch_frame_t *frame    = dispatch->active;

    if (kind == kTunnelFlowFinish && ! line->is_packet_line)
    {
        /* Origination belongs to tunnelCloseFrom(). A recipient can only
         * forward the same Finish once, away from its sender. */
        if (frame == NULL || frame->line != line || ! frame->may_forward_finish || frame->upstream != upstream)
            return kTunnelPayloadRefused;
        frame->may_forward_finish = false;
    }

    if (! senderCanSubmit(dispatch, line, sender, kind, upstream))
    {
        discardPayload(line, payload);
        return kTunnelPayloadRefused;
    }
    if (! line->is_packet_line)
    {
        if (kind == kTunnelFlowInit)
        {
            if (! selectEdge(line, sender == NULL ? start->prev : sender, start))
                return kTunnelPayloadRefused;
        }
        else if (sender != NULL)
        {
            start = lineNeighbor(line, sender, upstream);
            if (start == NULL)
            {
                discardPayload(line, payload);
                return kTunnelPayloadRefused;
            }
        }
    }
    assert(start != NULL);
    return submitFlow(dispatch, start, line, kind, upstream, payload, admitted, delivery);
}

static void dispatchFlow(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                         tunnel_t *sender)
{
    worker_t *worker = dispatchWorker(line);
    const bool outer  = worker->dispatch.active == NULL;
    if (outer)
        wloopEnterOperation();
    discard dispatchDirectional(worker, start, line, kind, upstream, payload, sender, NULL, NULL);
    if (outer)
        leaveDispatch(worker);
}

void tunnelBindHostCallbacks(tunnel_t *t)
{
    t->fnDispatchFlow      = dispatchFlow;
    t->fnCloseFrom         = closeFrom;
    t->fnMakeTransparent   = makeTransparent;
    t->fnBypassPacket      = bypassPacket;
    t->fnNeighborAttached  = neighborAttached;
    t->fnSetPayloadBlocked = blockPayload;
}

tunnel_payload_result_t tunnelSubmitPayload(tunnel_t *self, line_t *line, bool upstream, sbuf_t *payload,
                                            bool *admitted, const tunnel_payload_delivery_t *delivery)
{
    assert(self != NULL && ! line->is_packet_line && payload != NULL);
    assert(delivery == NULL || (delivery->commit != NULL && delivery->settle != NULL));
    worker_t *worker = dispatchWorker(line);
    const bool outer  = worker->dispatch.active == NULL;
    if (outer)
        wloopEnterOperation();
    /* Only the optional settlement hook needs the allocation to survive
     * an inline close. Queued obligations share the FIFO's reference. */
    const bool hold = delivery != NULL && lineIsAlive(line);
    if (hold)
        lineRef(line);
    const tunnel_payload_result_t result =
        dispatchDirectional(worker, NULL, line, kTunnelFlowPayload, upstream, payload, self, admitted, delivery);
    if (delivery != NULL && result != kTunnelPayloadQueued)
        delivery->settle(delivery->context, result == kTunnelPayloadInline);
    if (hold)
        lineUnref(line);
    if (outer)
        leaveDispatch(worker);
    return result;
}

void tunnelDispatchQuiesce(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(worker->loop != NULL && dispatch->active == NULL && ! dispatch->driving);
    dispatch->stopping = true;
    worker->loop->on_boundary = NULL;
    cancelFeedbackQueue(&dispatch->feedback_ready);
    struct list_node *node;
    list_for_each(node, queueHead(&dispatch->runnable))
        cancelFeedbackQueue(&list_entry(node, tunnel_dispatch_entry_t, node)->line->feedback_waiters);
    list_for_each(node, queueHead(&dispatch->gates))
        cancelFeedbackQueue(&list_entry(node, tunnel_payload_gate_t, inventory)->line->feedback_waiters);
    if (wloopDeferPending(&dispatch->wake))
        discard wloopDeferCancel(worker->loop, &dispatch->wake);
}

void tunnelDispatchDrain(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(worker->loop != NULL && dispatch->stopping && ! wloopDeferPending(&dispatch->wake));
    dispatch->draining = true;
    wloopEnterOperation();
    struct list_node *node;
    list_for_each(node, queueHead(&dispatch->gates))
        requestAbort(dispatch, list_entry(node, tunnel_payload_gate_t, inventory)->line);
    drive(worker);
    wloopLeaveOperation(worker->loop);
    assert(list_empty(&dispatch->runnable) && dispatch->aborts == NULL && list_empty(&dispatch->gates) &&
           ! queueHasEntries(&dispatch->feedback_ready));
}
