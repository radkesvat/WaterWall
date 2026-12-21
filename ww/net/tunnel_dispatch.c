#include "tunnel_dispatch.h"
#include "buffer_budget.h"
#include "line.h"
#include "loggers/internal_logger.h"
#include "tunnel_admission.h"
#include "whash.h"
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
    struct tunnel_dispatch_entry_s *prev, *next; // Worker FIFO
    line_t                         *line;
    tunnel_t                       *start;
    tunnel_t                       *sender;
    sbuf_t                         *payload;
    tunnel_payload_delivery_t       delivery;
    buffer_budget_cost_t            cost;
    uint64_t                        payload_time_ms;
    tunnel_flow_kind_t              kind;
    bool                            upstream;
    bool                            transition; // Ordered notification. The worker owns the underlying request.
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
    struct tunnel_payload_gate_s *next;
    struct list_node              inventory;
    line_t                       *line;
    tunnel_t                     *target;
    tunnel_dispatch_entry_t      *head, *tail, *finish;
    tunnel_feedback_wait_t        wake;
    bool                          upstream, blocked;
} tunnel_payload_gate_t;

typedef struct tunnel_payload_state_s
{
    buffer_budget_t        budget[2];
    tunnel_payload_gate_t *gates;
    size_t                 parked;
} tunnel_payload_state_t;

static const buffer_budget_cost_t payloadLimits = {2U << 20, 8U << 20};

static tunnel_payload_state_t *payloadState(line_t *line)
{
    if (line->payloads == NULL)
    {
        line->payloads = memoryAllocateZero(sizeof(*line->payloads));
        bufferbudgetInit(&line->payloads->budget[0], payloadLimits);
        bufferbudgetInit(&line->payloads->budget[1], payloadLimits);
    }
    return line->payloads;
}

static void releasePayloadState(line_t *line)
{
    tunnel_payload_state_t *state = line->payloads;
    if (state->gates == NULL && ! state->budget[0].used.charge && ! state->budget[1].used.charge)
    {
        assert(state->parked == 0);
        memoryFree(state);
        line->payloads = NULL;
    }
}

static tunnel_payload_gate_t *payloadGate(const line_t *line, const tunnel_t *target, bool upstream)
{
    if (line->payloads != NULL)
        for (tunnel_payload_gate_t *gate = line->payloads->gates; gate != NULL; gate = gate->next)
            if (gate->target == target && gate->upstream == upstream)
                return gate;
    return NULL;
}

static void retireGates(line_t *line, const tunnel_t *target, bool transparent);

typedef struct tunnel_hop_key_s
{
    const line_t *line;
    size_t        slot;
} tunnel_hop_key_t;

typedef struct tunnel_hop_pending_s
{
    size_t count;
    bool   init;
} tunnel_hop_pending_t;

static bool sameHop(const tunnel_hop_key_t *a, const tunnel_hop_key_t *b)
{
    return a->line == b->line && a->slot == b->slot;
}

static size_t hashHop(const tunnel_hop_key_t *key)
{
    /* Mix the high bits too. Different pool items have aligned addresses. */
    const uintptr_t fields[] = {(uintptr_t) key->line, key->slot};
    return (size_t) calcHashBytesSeed(fields, sizeof(fields), 0);
}

#define i_type tunnel_hop_map_t
#define i_key  tunnel_hop_key_t
#define i_val  tunnel_hop_pending_t
#define i_eq   sameHop
#define i_hash hashHop
#include "stc/hmap.h"

/* Keep pending destructors independent of their cancellable FIFO positions
 * and of the hop index rebuilt on a packet bypass. */
#define i_type tunnel_transition_map_t
#define i_key  tunnel_hop_key_t
#define i_val  transition_request_t
#define i_eq   sameHop
#define i_hash hashHop
#include "stc/hmap.h"

/* Only a branch or merge needs extra route storage. Keep its first
 * exceptional edge with the tail so a single choice needs one allocation. */
typedef struct tunnel_edge_s
{
    tunnel_t             *from, *to;
    struct tunnel_edge_s *next;
} tunnel_edge_t;

typedef struct tunnel_route_s
{
    tunnel_t      *tail;
    tunnel_edge_t  first;
} tunnel_route_t;

static tunnel_hop_key_t hopKey(const line_t *line, const tunnel_t *target, bool upstream)
{
    return (tunnel_hop_key_t) {.line = line, .slot = 2U * target->chain_index + (unsigned) upstream};
}

static tunnel_hop_key_t transitionKey(const line_t *line, const tunnel_t *t)
{
    return (tunnel_hop_key_t) {.line = line, .slot = t->chain_index};
}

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

static tunnel_t *lineNeighbor(const line_t *line, tunnel_t *self, bool upstream)
{
    if (! upstream && self == line->creator)
        return NULL;
    const tunnel_route_t *route = line->selected_route;
    if (route != NULL)
    {
        /* The configured next at the end of a chosen path may lead
         * back into it. Only a successful Init extends that path. */
        if (upstream && self == route->tail)
            return NULL;
        for (const tunnel_edge_t *edge = &route->first; edge != NULL; edge = edge->next)
        {
            if (upstream ? edge->from == self : edge->to == self)
                return upstream ? edge->to : edge->from;
        }
    }
    /* A nonreciprocal hop exists only after selection. */
    if (upstream && (self->next == line->creator || (self->next != NULL && self->next->prev != self)))
        return NULL;
    return upstream ? self->next : self->prev;
}

static bool neighborAttached(tunnel_t *self, line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    if (line->aborting)
        return false;
    tunnel_t *neighbor = lineNeighbor(line, self, upstream);
    return neighbor != NULL && lineTunnelIsAttached(line, neighbor);
}

static bool freshSlot(const line_t *line, const tunnel_t *t)
{
    return tunnelIsEnabledForLine(t, line) && ! lineTunnelIsAttached(line, t);
}

/* Selection fixes the route before the call can queue or enter a callback.
 * Only actual delivery attaches the destination. A pending Init already
 * reserves the single open end, even if it is the default branch. */
static bool selectEdge(line_t *line, tunnel_t *from, tunnel_t *to)
{
    if (from == NULL || to == NULL || line->init_queued)
        return false;

    /* Slot numbers are only meaningful inside one finalized chain. This
     * includes resolved Init on an otherwise ordinary reciprocal pair. */
    tunnel_chain_t *chain = line->creator->chain;
    if (UNLIKELY(chain == NULL || ! chain->finalized || from->chain != chain || to->chain != chain ||
                 line->pools != chain->line_pools))
    {
        LOGF("Normal Init does not belong to this line's finalized chain");
        abortProgramNow(1);
    }
    if (! lineTunnelIsAttached(line, from) || ! freshSlot(line, to))
        return false;

    const bool      ordinary = from->next == to && to->prev == from;
    tunnel_route_t *route    = line->selected_route;
    if (route == NULL)
    {
        if (ordinary)
            return true; // The default successor is the fresh target checked above.
        tunnel_t *next = lineNeighbor(line, from, true);
        if (next != NULL && ! freshSlot(line, next))
            return false;

        route                = memoryAllocate(sizeof(*route));
        *route               = (tunnel_route_t) {.tail = to, .first = {.from = from, .to = to}};
        line->selected_route = route;
        return true;
    }

    if (route->tail != from)
        return false;
    route->tail = to;
    if (! ordinary)
    {
        tunnel_edge_t *edge = memoryAllocate(sizeof(*edge));
        *edge               = (tunnel_edge_t) {.from = from, .to = to, .next = route->first.next};
        route->first.next   = edge;
    }
    return true;
}

static void releaseRoute(line_t *line)
{
    tunnel_edge_t *edge = line->selected_route->first.next;
    while (edge != NULL)
    {
        tunnel_edge_t *next = edge->next;
        memoryFree(edge);
        edge = next;
    }
    memoryFree(line->selected_route);
    line->selected_route = NULL;
}

/* Only creator registration and delivered Init may attach a fresh slot.
 * Retirement leaves the protocol disabled for the rest of this lifetime. */
static bool lineRegisterParticipant(line_t *line, const tunnel_t *t)
{
    assert(lineIsOnCurrentWorker(line) && line->creator != NULL && ! line->aborting);
    if (! freshSlot(line, t))
        return false;
    uint16_t index = t->chain_index;
    line->attached_tunnels_mask[index / kTunnelMaskWordBits] |= UINT64_C(1) << (index % kTunnelMaskWordBits);
    return true;
}

static void disableProtocol(line_t *line, const tunnel_t *t)
{
    assert(t->chain_index < kMaxChainLen);
    debugAssertZeroBuf(line->tunnels_line_state + t->lstate_offset, t->lstate_size);
    uint16_t index = t->chain_index;
    line->enabled_tunnels_mask[index / kTunnelMaskWordBits] &= ~(UINT64_C(1) << (index % kTunnelMaskWordBits));
}

static void retireParticipant(line_t *line, const tunnel_t *t)
{
    /* A retired slot must remain distinct from one still waiting for Init. */
    disableProtocol(line, t);
    uint16_t index = t->chain_index;
    line->attached_tunnels_mask[index / kTunnelMaskWordBits] &= ~(UINT64_C(1) << (index % kTunnelMaskWordBits));
    if (line->payloads != NULL)
        retireGates(line, t, false);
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

static transition_request_t *queuedTransition(tunnel_dispatch_t *dispatch, const line_t *line, const tunnel_t *t)
{
    if (dispatch->transitions == NULL)
        return NULL;
    tunnel_transition_map_t_value *value =
        tunnel_transition_map_t_get_mut(dispatch->transitions, transitionKey(line, t));
    return value == NULL ? NULL : &value->second;
}

/* Copy before calling out. A callback can grow or modify the table. */
static transition_request_t takeTransition(tunnel_dispatch_t *dispatch, const line_t *line, const tunnel_t *t)
{
    const transition_request_t *pending = queuedTransition(dispatch, line, t);
    if (pending == NULL)
        return (transition_request_t) {0};
    transition_request_t request = *pending;
    tunnel_transition_map_t_erase(dispatch->transitions, transitionKey(line, t));
    return request;
}

static bool slotRetiring(const line_t *line, const tunnel_t *t)
{
    tunnel_dispatch_t             *dispatch = &dispatchWorker(line)->dispatch;
    const tunnel_dispatch_frame_t *frame    = activeFrame(dispatch, line, t);
    return (frame != NULL && (frame->pending.kind != kTransitionNone || frame->kind == kTunnelFlowFinish)) ||
           queuedTransition(dispatch, line, t) != NULL;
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
    disableProtocol(line, t);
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
        line->payloads == NULL ? (buffer_budget_t) {.limits = payloadLimits} : line->payloads->budget[upstream];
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
    return line->payloads != NULL && line->payloads->budget[upstream].used.charge != 0;
}

bool tunnelPayloadShouldYield(const line_t *line, bool upstream)
{
    discard dispatchWorker(line);
    assert(! line->is_packet_line);
    if (line->payloads == NULL)
        return false;
    const buffer_budget_cost_t used = line->payloads->budget[upstream].used;
    return used.bytes >= kTunnelPayloadHandoffBytes || used.charge >= payloadLimits.charge / 2;
}

bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream)
{
    discard                      dispatchWorker(line);
    const tunnel_payload_gate_t *gate = payloadGate(line, self, upstream);
    return gate != NULL && (gate->head != NULL || gate->finish != NULL);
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
        discard takeTransition(dispatch, line, target);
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
        retireParticipant(line, target);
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
    transition_request_t pending = takeTransition(dispatch, line, t);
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

static void indexEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    if (entry->transition)
        return;
    entry->start                 = pendingTarget(dispatch, entry);
    const tunnel_hop_key_t key   = hopKey(entry->line, entry->start, entry->upstream);
    tunnel_hop_pending_t  *pending =
        &tunnel_hop_map_t_insert(dispatch->hops, key, (tunnel_hop_pending_t) {0}).ref->second;
    ++pending->count;
    if (entry->kind == kTunnelFlowInit)
        pending->init = true;
}

/* Moving an entry within the worker FIFO preserves ownership. */
static void linkWorkerEntryAfter(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *after,
                                 tunnel_dispatch_entry_t *entry)
{
    tunnel_dispatch_entry_t **link = after == NULL ? &dispatch->head : &after->next;
    entry->prev                    = after;
    entry->next                    = *link;
    *link                          = entry;
    if (entry->next != NULL)
        entry->next->prev = entry;
    else
        dispatch->tail = entry;
}

static void unlinkWorkerEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    if (entry->prev != NULL)
        entry->prev->next = entry->next;
    else
        dispatch->head = entry->next;
    if (entry->next != NULL)
        entry->next->prev = entry->prev;
    else
        dispatch->tail = entry->prev;
}

static bool hasBacklog(const line_t *line)
{
    return lineRunnableEventCount(line) != 0 || (line->payloads != NULL && line->payloads->parked != 0);
}

static void appendEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    /* A line's entire backlog shares one reference. Its length must not
     * consume the line's fixed-width reference count. */
    if (! hasBacklog(entry->line))
        lineRef(entry->line);
    if (dispatch->hops == NULL && dispatch->head != NULL)
    {
        dispatch->hops = memoryAllocateZero(sizeof(*dispatch->hops));
        indexEntry(dispatch, dispatch->head);
    }
    if (dispatch->hops != NULL)
        indexEntry(dispatch, entry);
    linkWorkerEntryAfter(dispatch, dispatch->tail, entry);
    ++dispatch->count;
    ++entry->line->runnable_event_count;
    if (entry->upstream)
        ++entry->line->runnable_upstream_count;
}

static tunnel_hop_pending_t *findHop(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *target, bool upstream)
{
    tunnel_hop_map_t_value *value = tunnel_hop_map_t_get_mut(dispatch->hops, hopKey(line, target, upstream));
    return value == NULL ? NULL : &value->second;
}

static size_t pendingForHop(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *target, bool upstream)
{
    if (dispatch->hops == NULL)
    {
        tunnel_dispatch_entry_t *only = dispatch->head;
        return only != NULL && ! only->transition && only->line == line && only->upstream == upstream &&
               pendingTarget(dispatch, only) == target;
    }
    const tunnel_hop_pending_t *pending = findHop(dispatch, line, target, upstream);
    return pending == NULL ? 0 : pending->count;
}

/* The open end of a path is unique. An unrelated uninitialized slot
 * cannot claim a pending Init, even if its line has a backlog. */
static bool awaitsInit(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *target)
{
    if (! line->init_queued || ! freshSlot(line, target))
        return false;
    tunnel_t *prev = lineNeighbor(line, target, false);
    if (prev == NULL || ! lineTunnelIsAttached(line, prev))
        return false;
    if (dispatch->hops == NULL)
        return dispatch->head->line == line && dispatch->head->start == target;
    const tunnel_hop_pending_t *pending = findHop(dispatch, line, target, true);
    return pending != NULL && pending->init;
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
 * frame to finish forwarding before moving the queued input to the new hop.
 * A lone unindexed entry resolves its destination directly at delivery. */
static void mergePacketBypass(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *relay)
{
    assert(line->is_packet_line && ! tunnelIsEnabledForLine(relay, line));
    if (dispatch->hops == NULL || lineRunnableEventCount(line) == 0 || activeFrame(dispatch, line, relay) != NULL)
        return;
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_hop_map_t_value *old = tunnel_hop_map_t_get_mut(dispatch->hops, hopKey(line, relay, up));
        if (old == NULL)
            continue;

        // Reindex only this relay's entries. Inserting a new hop can move the table.
        size_t remaining = old->second.count;
        tunnel_hop_map_t_erase_entry(dispatch->hops, old);
        tunnel_dispatch_entry_t *output = NULL;
        for (tunnel_dispatch_entry_t *it = dispatch->tail, *prev; it != NULL; it = prev)
        {
            prev = it->prev;
            if (it->line != line || it->upstream != up)
                continue;
            if (it->start != relay)
            {
                if (output == NULL && isPacketRelayOutput(it, relay))
                    output = it;
                continue;
            }
            if (output != NULL)
            {
                unlinkWorkerEntry(dispatch, it);
                linkWorkerEntryAfter(dispatch, output, it);
            }
            indexEntry(dispatch, it);
            if (--remaining == 0)
                break;
        }
        assert(remaining == 0);
    }
}

/* Only the worker loop consumes queued events. Remove the head before
 * calling out so a new submission sees just the remaining backlog. */
static void unlinkHead(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    assert(entry == dispatch->head && dispatch->active == NULL);
    line_t *line = entry->line;
    if (dispatch->hops != NULL && ! entry->transition)
    {
        const tunnel_hop_key_t  key   = hopKey(line, entry->start, entry->upstream);
        tunnel_hop_map_t_value *value = tunnel_hop_map_t_get_mut(dispatch->hops, key);
        assert(value != NULL && value->second.count != 0);
        tunnel_hop_pending_t *pending = &value->second;
        if (entry->kind == kTunnelFlowInit)
            pending->init = false;
        if (--pending->count == 0)
            tunnel_hop_map_t_erase_entry(dispatch->hops, value);
    }
    unlinkWorkerEntry(dispatch, entry);
    --dispatch->count;
    assert(line->runnable_event_count != 0 && (! entry->upstream || line->runnable_upstream_count != 0));
    --line->runnable_event_count;
    if (entry->upstream)
        --line->runnable_upstream_count;
    if (! line->is_packet_line && ! entry->transition && entry->kind == kTunnelFlowInit)
        line->init_queued = false;
}

/* Queue the original payload without running any receive-side logic. Each
 * entry owns its buffer and optional route until delivery or cancellation.
 * Heap allocation fails fatally on exhaustion. */
static void parkEntry(tunnel_payload_gate_t *gate, tunnel_dispatch_entry_t *entry)
{
    ++gate->line->payloads->parked;
    if (entry->kind == kTunnelFlowFinish)
    {
        assert(gate->finish == NULL);
        gate->finish = entry;
        return;
    }
    if (entry->resuming)
    {
        /* Reblocked after promotion but before the next worker quantum. */
        entry->resuming = false;
        entry->next     = gate->head;
        gate->head      = entry;
    }
    else
    {
        entry->next = NULL;
        if (gate->tail == NULL)
            gate->head = entry;
        else
            gate->tail->next = entry;
    }
    if (entry->next == NULL)
        gate->tail = entry;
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
        buffer_budget_t *budget = &payloadState(line)->budget[upstream];
        if (! payloadCost(line, payload, snapshot, &cost) || ! bufferbudgetTryAcquire(budget, cost))
        {
            releasePayloadState(line);
            requestAbort(dispatch, line);
            discardPayload(line, payload);
            return false;
        }
    }
    tunnel_dispatch_entry_t *entry = memoryAllocateZero(sizeof(*entry) + (snapshot ? sizeof(routing_context_t) : 0));
    if (replay)
    {
        busy->waiting    = true;
        entry->replay    = true;
        entry->reconcile = busy->reconcile;
    }
    entry->start    = start;
    entry->line     = line;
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
    entry->has_route = snapshot;
    if (snapshot)
        *entry->route = routingcontextSnapshot(&line->routing_context);
    if (! line->is_packet_line && kind == kTunnelFlowInit)
        line->init_queued = true;
    if (line->is_packet_line)
    {
        const tunnel_dispatch_frame_t *frame     = dispatch->active;
        const bool                     same_line = frame != NULL && frame->line == line;
        entry->sender                            = same_line ? frame->target : NULL;
        entry->packet_reply =
            payload != NULL && same_line && frame->upstream != upstream && tunnelIsEnabledForLine(entry->sender, line);
    }
    /* A delivery submitted before the block may still be runnable. Preserve
     * that order by moving this one at dequeue too if it has a predecessor. */
    if (gate != NULL && kind == kTunnelFlowPayload && ! pendingForHop(dispatch, line, start, upstream))
    {
        if (! hasBacklog(line))
            lineRef(line);
        parkEntry(gate, entry);
    }
    else
        appendEntry(dispatch, entry);
    return true;
}

static void dispatchBoundary(wloop_t *loop);

/* A fresh worker or line starts zeroed. Park waiters beside their own
 * backlog, so a busy line does not block or repeatedly wake a quiet one. */
static bool hasFeedbackWaiters(const struct list_head *queue)
{
    return queue->next != NULL && ! list_empty(queue);
}

static struct list_head *feedbackQueue(struct list_head *queue)
{
    if (queue->next == NULL)
        list_init(queue);
    return queue;
}

static void wakeFeedback(tunnel_dispatch_t *dispatch, line_t *line)
{
    if (lineRunnableEventCount(line) == 0 && hasFeedbackWaiters(&line->feedback_waiters))
    {
        list_splice_tail_init(&line->feedback_waiters, feedbackQueue(&dispatch->feedback_ready));
        getCurrentWorkerLoop()->on_boundary = dispatchBoundary;
    }
}

static line_t *waitingFor(const tunnel_feedback_wait_t *item)
{
    if (lineRunnableEventCount(item->line) != 0)
        return item->line;
    if (item->companion != NULL && lineRunnableEventCount(item->companion) != 0)
        return item->companion;
    if (item->wait_open)
        return payloadGate(item->line, item->receiver, item->upstream) == NULL ? NULL : item->line;
    if (item->wait_payload)
    {
        line_t *target = item->companion != NULL ? item->companion : item->line;
        if (item->receiver == NULL ? tunnelPayloadPending(target, item->upstream)
                                   : tunnelReceiverPayloadPending(item->receiver, target, item->upstream))
            return target;
    }
    return NULL;
}

/* Park only the first decision on each primary line. Reconsider both
 * backlogs at delivery. Later decisions must not overtake an earlier
 * one whose companion is still waiting for a yielded FIFO position. */
static void scheduleFeedback(worker_t *worker, tunnel_feedback_wait_t *item)
{
    line_t *pending = waitingFor(item);
    if (pending != NULL)
        list_add_tail(&item->node, feedbackQueue(&pending->feedback_waiters));
    else
    {
        list_add_tail(&item->node, feedbackQueue(&worker->dispatch.feedback_ready));
        worker->loop->on_boundary = dispatchBoundary;
    }
}

static line_t *unlinkFeedback(tunnel_feedback_wait_t *item)
{
    line_t    *line   = item->line;
    worker_t  *worker = dispatchWorker(line);
    const bool ordered = item->order.next != NULL;
    const bool first   = ! ordered || line->ordered_decisions.next == &item->order;
    if (ordered)
        list_del(&item->order);
    if (first)
    {
        list_del(&item->node);
        if (ordered && ! list_empty(&line->ordered_decisions))
            scheduleFeedback(worker, list_first_entry(&line->ordered_decisions, tunnel_feedback_wait_t, order));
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
    while (hasFeedbackWaiters(queue))
    {
        /* Cancel successors first. No new position may be published after
         * the worker has started walking the parked and ready inventories. */
        tunnel_feedback_wait_t *first = list_first_entry(queue, tunnel_feedback_wait_t, node);
        if (first->order.next != NULL)
        {
            struct list_head *order = &first->line->ordered_decisions;
            while (order->prev != &first->order)
                tunnelCancelFeedback(list_entry(order->prev, tunnel_feedback_wait_t, order));
        }
        tunnelCancelFeedback(first);
    }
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
        return item->line == line && item->companion == companion && item->run == request.run &&
               item->userdata == request.userdata && item->wait_payload == request.wait_payload &&
               item->upstream == request.upstream && item->receiver == request.receiver &&
               item->wait_open == request.wait_open;

    lineRef(line);
    if (companion != NULL)
        lineRef(companion);
    *item = request;
    if (! item->wait_payload)
        list_add_tail(&item->order, feedbackQueue(&line->ordered_decisions));
    if (item->wait_payload || line->ordered_decisions.next == &item->order)
    {
        scheduleFeedback(worker, item);
        if (dispatch->active == NULL && ! dispatch->driving)
            wloopRequestBoundary(loop);
    }
    return true;
}

bool tunnelAfterLinkedFeedback(line_t *line, line_t *companion, tunnel_feedback_wait_t *item, void (*run)(void *),
                               void *userdata)
{
    return afterFeedback(
        item, (tunnel_feedback_wait_t) {.line = line, .companion = companion, .run = run, .userdata = userdata});
}

bool tunnelAfterReceiverPayload(tunnel_t *self, line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                void (*run)(void *), void *userdata)
{
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line         = line,
                                                   .receiver     = self,
                                                   .wait_payload = true,
                                                   .upstream     = upstream,
                                                   .run          = run,
                                                   .userdata     = userdata});
}

bool tunnelAfterPayload(line_t *line, bool upstream, tunnel_feedback_wait_t *item, void (*run)(void *), void *userdata)
{
    return tunnelAfterReceiverPayload(NULL, line, upstream, item, run, userdata);
}

bool tunnelAfterLinkedPayload(line_t *source, line_t *destination, bool upstream, tunnel_feedback_wait_t *item,
                              void (*run)(void *), void *userdata)
{
    /* A reader selecting a replacement backend may have only source
     * feedback left. Its own parked input can depend on this callback. */
    if (destination == NULL)
        return tunnelAfterFeedback(source, item, run, userdata);
    return afterFeedback(item,
                         (tunnel_feedback_wait_t) {.line         = source,
                                                   .companion    = destination,
                                                   .wait_payload = true,
                                                   .upstream     = upstream,
                                                   .run          = run,
                                                   .userdata     = userdata});
}

bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream)
{
    if (line->payloads == NULL || ! lineIsAlive(line) || line->aborting)
        return false;
    discard                      dispatchWorker(line);
    tunnel_t                    *target = lineNeighbor(line, self, upstream);
    const tunnel_payload_gate_t *gate   = payloadGate(line, target, upstream);
    if (gate == NULL || gate->blocked)
        return gate != NULL;
    /* A live writer waits for the earlier replay to drain. A received
     * Finish has one final opportunity to append to the ready FIFO. */
    const tunnel_dispatch_frame_t *frame = currentFrame(self, line);
    return frame == NULL || frame->kind != kTunnelFlowFinish;
}

bool tunnelAfterNeighborGateClears(tunnel_t *self, line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                   void (*run)(void *), void *userdata)
{
    if (! lineCanStartWork(line, self))
        return false;
    discard   dispatchWorker(line);
    tunnel_t *target = lineNeighbor(line, self, upstream);
    return target != NULL && afterFeedback(item,
                                           (tunnel_feedback_wait_t) {.line         = line,
                                                                     .receiver     = target,
                                                                     .wait_payload = true,
                                                                     .wait_open    = true,
                                                                     .upstream     = upstream,
                                                                     .run          = run,
                                                                     .userdata     = userdata});
}

static void runFeedback(tunnel_dispatch_t *dispatch)
{
    tunnel_feedback_wait_t *item    = list_first_entry(&dispatch->feedback_ready, tunnel_feedback_wait_t, node);
    line_t            *pending = waitingFor(item);
    if (pending != NULL)
    {
        list_move_tail(&item->node, feedbackQueue(&pending->feedback_waiters));
        return;
    }
    void (*run)(void *) = item->run;
    void   *userdata    = item->userdata;
    line_t *companion   = item->companion;
    line_t *line        = unlinkFeedback(item);
    if (lineIsAlive(line) && ! line->aborting)
        run(userdata);
    if (companion != NULL)
        lineUnref(companion);
    lineUnref(line);
}

static void releaseGate(tunnel_payload_gate_t *gate)
{
    line_t *line = gate->line;
    assert(gate->head == NULL && gate->finish == NULL);
    tunnelCancelFeedback(&gate->wake);
    list_del(&gate->inventory);
    tunnel_payload_gate_t **link = &line->payloads->gates;
    while (*link != gate)
        link = &(*link)->next;
    *link = gate->next;
    memoryFree(gate);
    releasePayloadState(line);
    wakeFeedback(&dispatchWorker(line)->dispatch, line);
}

/* Preserve the shared backlog reference and original charge in transit.
 * A detached gate returns stale entries to ordinary cancellation, where
 * settlement is safe even if it initiates a close of its own. */
static void makeRunnable(tunnel_dispatch_t *dispatch, tunnel_payload_gate_t *gate, bool finish)
{
    tunnel_dispatch_entry_t *entry = finish ? gate->finish : gate->head;
    if (finish)
        gate->finish = NULL;
    else
    {
        gate->head = entry->next;
        if (gate->head == NULL)
            gate->tail = NULL;
    }
    entry->resuming = true;
    appendEntry(dispatch, entry);
    --gate->line->payloads->parked;
}

static void armGate(worker_t *worker, tunnel_payload_gate_t *gate);

static void resumePayload(void *userdata)
{
    tunnel_payload_gate_t *gate   = userdata;
    worker_t              *worker = dispatchWorker(gate->line);
    assert(! tunnelDispatchHasRunnableEntries(gate->line));
    if (gate->head != NULL && ! gate->blocked)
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
    gate->wake = (tunnel_feedback_wait_t) {.line = gate->line, .run = resumePayload, .userdata = gate};
    scheduleFeedback(worker, &gate->wake);
}

static void openGate(worker_t *worker, tunnel_payload_gate_t *gate)
{
    gate->blocked = false;
    if (gate->head == NULL && gate->finish == NULL &&
        ! pendingForHop(&worker->dispatch, gate->line, gate->target, gate->upstream))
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
        while (gate->head != NULL)
            makeRunnable(&worker->dispatch, gate, false);
        if (gate->finish != NULL)
            makeRunnable(&worker->dispatch, gate, true);
        releaseGate(gate);
    }
}

static void blockPayload(tunnel_t *self, line_t *line, bool upstream, bool block)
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
            tunnel_payload_state_t *state = payloadState(line);
            gate                          = memoryAllocateZero(sizeof(*gate));
            gate->line                    = line;
            gate->target                  = self;
            gate->upstream                = upstream;
            gate->next                    = state->gates;
            state->gates                  = gate;
            list_add_tail(&gate->inventory, feedbackQueue(&dispatch->gates));
        }
        gate->blocked = true;
        if (gate->finish == NULL)
            tunnelCancelFeedback(&gate->wake);
    }
    else if (gate != NULL)
    {
        openGate(worker, gate);
        if (dispatch->active == NULL && ! dispatch->driving)
            wloopRequestBoundary(worker->loop);
    }
}

static void settleEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    line_t *line = entry->line;
    unlinkHead(dispatch, entry);

    if (dispatch->stopping && lineIsAlive(line) && ! line->is_packet_line)
        requestAbort(dispatch, line);

    const bool deliverable = ! dispatch->stopping && lineIsAlive(line) && ! line->aborting &&
                             (! entry->packet_reply || tunnelIsEnabledForLine(entry->sender, line));
    if (deliverable && line->payloads != NULL && ! entry->transition)
    {
        tunnel_payload_gate_t *gate = payloadGate(line, entry->start, entry->upstream);
        if (gate != NULL && ((entry->kind == kTunnelFlowPayload && (! entry->resuming || gate->blocked)) ||
                             (entry->kind == kTunnelFlowFinish && ! gate->blocked && gate->head != NULL)))
        {
            parkEntry(gate, entry);
            wakeFeedback(dispatch, line);
            return;
        }
    }
    if (entry->payload != NULL && ! line->is_packet_line)
    {
        bufferbudgetRelease(&line->payloads->budget[entry->upstream], entry->cost);
        releasePayloadState(line);
    }
    dispatch->delivering = entry;
    /* Keep the FIFO reference through the final delivery and settlement.
     * A callback starting a new backlog takes a separate hold in appendEntry. */
    const bool                       release_line = ! hasBacklog(line);
    const tunnel_payload_delivery_t *delivery  = entry->delivery.commit == NULL ? NULL : &entry->delivery;
    bool                             delivered = false;
    if (entry->transition)
    {
        /* During forced cleanup the abort walk takes the request, even
         * when its FIFO notification has already been removed. */
        if (deliverable)
        {
            tunnel_dispatch_frame_t frame = {
                .line = line, .target = entry->start, .pending = takeTransition(dispatch, line, entry->start)};
            if (frame.pending.kind != kTransitionNone)
                settleTransition(dispatch, &frame);
        }
    }
    else if (! deliverable)
        discardPayload(line, entry->payload);
    else
    {
        routing_context_t saved;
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

static void drive(void *userdata)
{
    worker_t          *worker   = userdata;
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    wloop_t           *loop     = worker->loop;
    assert(currentThreadOwnsWorker(worker->wid) && dispatch->active == NULL && ! dispatch->driving);
    const bool cleanup = wloopIsQuiescing(loop) && ! dispatch->stopping;
    /* A fresh root may decide for a quiet line while the FIFO awaits its wake. */
    unsigned remaining = wloopDeferPending(&dispatch->wake) ? 0 : kTunnelDispatchQuantum;
    unsigned decisions = kTunnelDispatchQuantum;
    size_t   bytes     = 0;
    for (;;)
    {
        dispatch->driving = true;
        while ((dispatch->aborts != NULL || dispatch->head != NULL) && (dispatch->stopping || remaining != 0))
        {
            /* Exclusive teardown can settle a late rejection or forward
             * final bytes. Never consume a previously queued ordinary event. */
            const tunnel_dispatch_entry_t *next = dispatch->head;
            if (cleanup && dispatch->aborts == NULL && next != NULL && ! next->transition && ! next->final_output &&
                (next->line->is_packet_line || next->kind != kTunnelFlowFinish))
                break;
            if (! dispatch->stopping)
                --remaining;
            if (dispatch->aborts != NULL)
                settleAbort(dispatch);
            else
            {
                bytes += next->cost.bytes;
                settleEntry(dispatch, dispatch->head);
                if (bytes >= 2U * kTunnelPayloadHandoffBytes)
                    remaining = 0;
            }
        }
        dispatch->driving = false;
        /* A decision is an independent producer, so CanStartBatch must be
         * usable here. Its own submissions share this pass's remaining quota. */
        if (dispatch->stopping || cleanup || decisions == 0 || ! hasFeedbackWaiters(&dispatch->feedback_ready))
            break;
        --decisions;
        runFeedback(dispatch);
    }
    loop->on_boundary = NULL;
    if (! dispatch->stopping && ! cleanup &&
        (dispatch->head != NULL || dispatch->aborts != NULL || hasFeedbackWaiters(&dispatch->feedback_ready)))
    {
        if (! wloopDeferPending(&dispatch->wake) && ! wloopDefer(loop, &dispatch->wake, resumeDispatch, worker))
            dispatch->stopping = true;
    }
    if (dispatch->head == NULL && dispatch->hops != NULL)
    {
        assert(tunnel_hop_map_t_is_empty(dispatch->hops));
        tunnel_hop_map_t_drop(dispatch->hops);
        memoryFree(dispatch->hops);
        dispatch->hops = NULL;
    }
    if (dispatch->transitions != NULL && tunnel_transition_map_t_is_empty(dispatch->transitions))
    {
        tunnel_transition_map_t_drop(dispatch->transitions);
        memoryFree(dispatch->transitions);
        dispatch->transitions = NULL;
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
    if (queuedTransition(dispatch, line, start) != NULL)
        return false;
    return pendingForHop(dispatch, line, resolveTarget(start, line, upstream), upstream) == 0;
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

static tunnel_payload_result_t submitFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line,
                                          tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload, bool *admitted,
                                          const tunnel_payload_delivery_t *delivery)
{
    /* A retired receiver can never rejoin. For a fresh slot only a valid
     * pending Init permits Payload, and that Init must run first. */
    const bool finish    = kind == kTunnelFlowFinish && ! line->is_packet_line;
    const bool wait_init = kind == kTunnelFlowPayload && ! line->is_packet_line && ! lineTunnelIsAttached(line, start);
    if ((finish && ! lineTunnelIsAttached(line, start)) || (wait_init && ! awaitsInit(dispatch, line, start)))
    {
        discardPayload(line, payload);
        return kTunnelPayloadRefused;
    }

    tunnel_dispatch_frame_t *busy = NULL;
    tunnel_payload_gate_t   *gate = payloadGate(line, start, upstream);
    if (wait_init || ! canEnter(dispatch, start, line, upstream, finish, &busy) ||
        (gate != NULL && (payload != NULL || (finish && ! gate->blocked && gate->head != NULL))))
    {
        /* A direct owner can flush final bytes through an attached
         * companion (e.g. PacketsToStream) during exclusive cleanup. The
         * handoff must still wait for the active line to unwind. A fresh
         * reversal or Init would have no service turn. The stop request
         * itself does not change effective loop admission. */
        const wloop_t *loop         = getCurrentWorker()->loop;
        const bool                     final_output = ! finish && ! dispatch->stopping && wloopIsQuiescing(loop);
        const tunnel_dispatch_frame_t *frame = dispatch->active;
        if (final_output && (kind != kTunnelFlowPayload || wait_init || line->is_packet_line || frame == NULL ||
                             frame->cleaning || frame->line == line || frame->upstream != upstream ||
                             (frame->kind != kTunnelFlowPayload && ! frame->may_forward_finish)))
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

    const bool delivered = deliver(dispatch, start, line, kind, upstream, payload, admitted, delivery, false);
    return delivered ? kTunnelPayloadInline : kTunnelPayloadRefused;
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
        (((dispatch->head != NULL || dispatch->aborts != NULL) && ! wloopDeferPending(&dispatch->wake)) ||
         hasFeedbackWaiters(&dispatch->feedback_ready)))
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
        retireParticipant(line, self);
        if (! line->aborting)
            finishSide(dispatch, self, line, true);
        if (! line->aborting)
            finishSide(dispatch, self, line, false);
    }
    else
    {
        disableProtocol(line, self);
        if (line->payloads != NULL)
            retireGates(line, self, true);
    }
    leaveLine(line);
}

/* The cleanup obligation survives cancellation of its FIFO entry at drain. */
static void deferTransition(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line, transition_request_t request)
{
    if (dispatch->transitions == NULL)
        dispatch->transitions = memoryAllocateZero(sizeof(*dispatch->transitions));
    const tunnel_hop_key_t key      = transitionKey(line, self);
    bool                   inserted = tunnel_transition_map_t_insert(dispatch->transitions, key, request).inserted;
    assert(inserted);
    discard inserted;
    if (line->aborting || dispatch->stopping)
    {
        requestAbort(dispatch, line);
        return;
    }

    tunnel_dispatch_entry_t *entry = memoryAllocateZero(sizeof(*entry));
    entry->line                    = line;
    entry->start                   = self;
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
    if (UNLIKELY(line->is_packet_line || line->creator == NULL || (active != NULL && active->target != self)))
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

    transition_request_t  action = {.kind = request, .cleanup = cleanup};
    transition_request_t *queued = queuedTransition(dispatch, line, self);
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

    const bool in_frame = frame != NULL && frame->line == line;
    const bool local    = ! line->is_packet_line && in_frame;
    /* A running callback may complete its batch despite a companion's
     * request. Only the forwarding defaults may emit from a transparent
     * slot. Independent producers need their own protocol permission. */
    const bool stale_local =
        local && (frame->cleaning || (! frame->transparent && ! tunnelIsEnabledForLine(frame->target, line)));
    /* A local frame or an independently admitted normal sender already
     * proves life. A target-only call can hold a stale allocation. */
    const bool check_sender = ! line->is_packet_line && sender != NULL && (! local || sender != frame->target);
    const bool can_send =
        check_sender ? lineCanStartWork(line, sender) : ! line->aborting && (in_frame || lineIsAlive(line));
    /* A received Finish can flush bounded final bytes in its own direction
     * before it forwards Finish. During shutdown preserve that write path. */
    const bool terminal_write = local && kind == kTunnelFlowPayload && frame->upstream == upstream &&
                                (frame->may_forward_finish || frame->kind == kTunnelFlowPayload);
    if (! can_send || stale_local ||
        ((dispatch->stopping || (local && frame->kind == kTunnelFlowFinish)) && kind != kTunnelFlowFinish &&
         ! terminal_write))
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
    t->fnSlotRetiring      = slotRetiring;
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
    for (tunnel_dispatch_entry_t *it = dispatch->head; it != NULL; it = it->next)
        cancelFeedbackQueue(&it->line->feedback_waiters);
    struct list_node *node;
    list_for_each(node, feedbackQueue(&dispatch->gates))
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
    list_for_each(node, feedbackQueue(&dispatch->gates))
        requestAbort(dispatch, list_entry(node, tunnel_payload_gate_t, inventory)->line);
    drive(worker);
    wloopLeaveOperation(worker->loop);
    assert(dispatch->head == NULL && dispatch->tail == NULL && dispatch->hops == NULL &&
           dispatch->transitions == NULL && dispatch->aborts == NULL && dispatch->count == 0 &&
           list_empty(&dispatch->gates) && ! hasFeedbackWaiters(&dispatch->feedback_ready));
    discard dispatch;
}
