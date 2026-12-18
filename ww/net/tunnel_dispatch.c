#include "tunnel_dispatch.h"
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
    TunnelLineCleanup cleanup;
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
    uint64_t                        payload_time_ms;
    tunnel_flow_kind_t              kind;
    bool                            upstream;
    bool                            transition; // Ordered notification. The worker owns the underlying request.
    bool                            final_output; // Direct teardown handoff to an already attached companion.
    bool                            packet_reply;
    bool                            has_route;
    bool                            replay;
    TunnelRouteReconcile            reconcile;
    routing_context_t               route[]; // Only queued datagrams and packets need a copy.
} tunnel_dispatch_entry_t;

typedef struct tunnel_hop_key_s
{
    const line_t *line;
    size_t        slot;
} tunnel_hop_key_t;

typedef struct tunnel_hop_queue_s
{
    size_t count;
    bool   init;
} tunnel_hop_queue_t;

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
#define i_val  tunnel_hop_queue_t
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

/* Most lines need no route storage. A branch or merge has at most one
 * exceptional edge per adjacent pair in the path. Do not retain a pointer
 * into this map across callbacks: another line can grow the table. */
typedef struct tunnel_edge_s
{
    tunnel_t             *from, *to;
    struct tunnel_edge_s *next;
} tunnel_edge_t;

typedef struct tunnel_route_s
{
    tunnel_t      *tail;
    tunnel_edge_t *edges;
} tunnel_route_t;

#define i_type tunnel_route_map_t
#define i_key  line_t *
#define i_val  tunnel_route_t
#include "stc/hmap.h"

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
    if (UNLIKELY(worker->wid != lineGetWID(line)))
    {
        LOGF(
            "Worker %u cannot dispatch a line owned by worker %u", (unsigned) worker->wid, (unsigned) lineGetWID(line));
        abortProgramNow(1);
    }
    return worker;
}

static tunnel_t *lineNeighbor(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *self, bool upstream)
{
    if (! upstream && self == line->dispatch_owner)
        return NULL;
    if (line->has_selected_edges)
    {
        /* The configured next at the end of a chosen path may lead
         * back into it. Only a successful Init extends that path. */
        const tunnel_route_t *route = &tunnel_route_map_t_get(dispatch->routes, line)->second;
        if (upstream && self == route->tail)
            return NULL;
        for (const tunnel_edge_t *edge = route->edges; edge != NULL; edge = edge->next)
        {
            if (upstream ? edge->from == self : edge->to == self)
                return upstream ? edge->to : edge->from;
        }
    }
    /* A nonreciprocal hop exists only after selection. */
    if (upstream && (self->next == line->dispatch_owner || (self->next != NULL && self->next->prev != self)))
        return NULL;
    return upstream ? self->next : self->prev;
}

static bool neighborAttached(tunnel_t *self, line_t *line, bool upstream)
{
    if (! lineIsAlive(line) || line->aborting || (! upstream && self == line->dispatch_owner))
        return false;
    tunnel_t *neighbor = lineNeighbor(&dispatchWorker(line)->dispatch, line, self, upstream);
    return neighbor != NULL && lineTunnelIsAttached(line, neighbor);
}

static bool freshSlot(const line_t *line, const tunnel_t *t)
{
    return tunnelIsActiveForLine(t, line) && ! lineTunnelIsAttached(line, t);
}

/* Selection fixes the route before the call can queue or enter a callback.
 * Only actual delivery attaches the destination. A pending Init already
 * reserves the single open end, even if it is the default branch. */
static bool selectEdge(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *from, tunnel_t *to)
{
    if (from == NULL || to == NULL || line->init_queued)
        return false;

    /* Slot numbers are only meaningful inside one finalized chain. This
     * includes resolved Init on an otherwise ordinary reciprocal pair. */
    tunnel_chain_t *chain = line->dispatch_owner->chain;
    if (UNLIKELY(chain == NULL || ! chain->finalized || from->chain != chain || to->chain != chain ||
                 line->pools != chain->line_pools))
    {
        LOGF("Normal Init does not belong to this line's finalized chain");
        abortProgramNow(1);
    }
    if (! lineTunnelIsAttached(line, from) || ! freshSlot(line, to))
        return false;

    const bool      ordinary = from->next == to && to->prev == from;
    tunnel_route_t *route;
    if (line->has_selected_edges)
    {
        route = &tunnel_route_map_t_get_mut(dispatch->routes, line)->second;
        if (route->tail != from)
            return false;
    }
    else
    {
        tunnel_t *next = lineNeighbor(dispatch, line, from, true);
        if (next != NULL && ! freshSlot(line, next))
            return false;
        if (ordinary)
            return true;
        if (dispatch->routes == NULL)
            dispatch->routes = memoryAllocateZero(sizeof(*dispatch->routes));
        route                    = &tunnel_route_map_t_insert(dispatch->routes, line, (tunnel_route_t) {0}).ref->second;
        line->has_selected_edges = true;
    }
    route->tail = to;
    if (! ordinary)
    {
        tunnel_edge_t *edge = memoryAllocate(sizeof(*edge));
        *edge               = (tunnel_edge_t) {.from = from, .to = to, .next = route->edges};
        route->edges        = edge;
    }
    return true;
}

static void releaseRoute(line_t *line)
{
    tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    tunnel_edge_t     *edge     = tunnel_route_map_t_get(dispatch->routes, line)->second.edges;
    tunnel_route_map_t_erase(dispatch->routes, line);
    while (edge != NULL)
    {
        tunnel_edge_t *next = edge->next;
        memoryFree(edge);
        edge = next;
    }
    if (tunnel_route_map_t_is_empty(dispatch->routes))
    {
        tunnel_route_map_t_drop(dispatch->routes);
        memoryFree(dispatch->routes);
        dispatch->routes = NULL;
    }
    line->has_selected_edges = false;
}

static bool hasParticipants(const line_t *line)
{
    for (unsigned i = 0; i < kTunnelMaskWordCount; ++i)
        if (line->live_tunnels_mask[i] != 0)
            return true;
    return false;
}

void lineRegisterParticipant(line_t *line, const tunnel_t *t)
{
    assert(lineIsAlive(line) && ! line->aborting && lineIsOnCurrentWorker(line) && line->dispatch_owner != NULL);
    assert(t->chain_index < kMaxChainLen && ! lineTunnelIsAttached(line, t) && tunnelIsActiveForLine(t, line));
    uint16_t index = t->chain_index;
    line->live_tunnels_mask[index / kTunnelMaskWordBits] |= UINT64_C(1) << (index % kTunnelMaskWordBits);
}

static void disableProtocol(line_t *line, const tunnel_t *t)
{
    assert(t->chain_index < kMaxChainLen);
    debugAssertZeroBuf(line->tunnels_line_state + t->lstate_offset, t->lstate_size);
    uint16_t index = t->chain_index;
    line->active_tunnels_mask[index / kTunnelMaskWordBits] &= ~(UINT64_C(1) << (index % kTunnelMaskWordBits));
}

static void retireParticipant(line_t *line, const tunnel_t *t)
{
    /* A retired slot must remain distinct from one still waiting for Init. */
    disableProtocol(line, t);
    uint16_t index = t->chain_index;
    line->live_tunnels_mask[index / kTunnelMaskWordBits] &= ~(UINT64_C(1) << (index % kTunnelMaskWordBits));
}

void lineRegisterCreator(line_t *line, tunnel_t *owner)
{
    discard dispatchWorker(line);
    assert(lineIsAlive(line) && ! line->is_packet_line);
    assert(owner != NULL && line->dispatch_owner == NULL && ! hasParticipants(line));
    line->dispatch_owner = owner;
    lineRegisterParticipant(line, owner);
}

void lineValidateDispatchRelease(const line_t *line)
{
    if (UNLIKELY(line->dispatch_depth != 0 || hasParticipants(line)))
    {
        LOGF("Directional line released with live participants or active callbacks");
        abortProgramNow(1);
    }
}

/* While the creator is attached there is no need to inspect the rest
 * of the live mask. Queued references can outlive logical death. */
static void releaseIfRetired(line_t *line)
{
    if (line->dispatch_depth == 0 && line->dispatch_owner != NULL &&
        ! lineTunnelIsAttached(line, line->dispatch_owner) && ! hasParticipants(line))
    {
        if (line->has_selected_edges)
            releaseRoute(line);
        lineDestroy(line);
    }
}

static void leaveLine(line_t *line)
{
    assert(line->dispatch_depth != 0);
    --line->dispatch_depth;
    if (line->dispatch_depth == 0 && linePendingDispatchCount(line) == 0)
        line->has_retiring_slots = false;
    releaseIfRetired(line);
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

bool tunnelPayloadWaiting(tunnel_t *self, line_t *line)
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
    return (frame != NULL && (frame->pending.kind != kTransitionNone || frame->kind == kTunnelFlowFin)) ||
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
    if (linePendingDispatchCount(line) != 0 && tunnelIsActiveForLine(t, line) &&
        activeFrame(&worker->dispatch, line, t) == NULL)
        mergePacketBypass(&worker->dispatch, line, t);
    disableProtocol(line, t);
}

/* A normal receiver never moves. Even after protocol cleanup it remains
 * the destination of queued and future deliveries until Finish. */
static tunnel_t *resolveTarget(tunnel_t *start, const line_t *line, bool upstream)
{
    if (line->is_packet_line)
        while (! tunnelIsActiveForLine(start, line))
            start = upstream ? start->next : start->prev;
    return start;
}

bool tunnelDispatchHasFeedback(const line_t *line)
{
    const worker_t *worker = dispatchWorker(line);
    return linePendingDispatchCount(line) != 0 || wloopClosePending(worker->loop);
}

bool tunnelDispatchCanStartBatch(const line_t *line)
{
    const worker_t          *worker   = dispatchWorker(line);
    const tunnel_dispatch_t *dispatch = &worker->dispatch;
    return ! dispatch->stopping && lineIsAlive(line) && ! line->aborting && dispatch->active == NULL &&
           ! dispatch->driving && linePendingDispatchCount(line) == 0 && ! wloopClosePending(worker->loop);
}

static void discardPayload(line_t *line, sbuf_t *payload)
{
    if (payload != NULL)
        lineReuseBuffer(line, payload);
}

/* Only normal-line events that can follow Init. The callback still gets
 * the real tunnel so its outgoing edge and dispatch identity stay intact. */
static const tunnel_t transparentHandlers = {
    .fnEstD     = tunnelDefaultDownStreamEst,
    .fnFinU     = tunnelDefaultUpStreamFin,
    .fnFinD     = tunnelDefaultDownStreamFinish,
    .fnPayloadU = tunnelDefaultUpStreamPayload,
    .fnPayloadD = tunnelDefaultDownStreamPayload,
    .fnPauseU   = tunnelDefaultUpStreamPause,
    .fnPauseD   = tunnelDefaultDownStreamPause,
    .fnResumeU  = tunnelDefaultUpStreamResume,
    .fnResumeD  = tunnelDefaultDownStreamResume,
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
    case kTunnelFlowFin:
        if (! frame->transparent || ! l->aborting)
            (upstream ? handlers->fnFinU : handlers->fnFinD)(t, l);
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
    const bool finish = ! line->is_packet_line && kind == kTunnelFlowFin;
    tunnel_t  *target = resolveTarget(start, line, upstream);
    if (! line->is_packet_line)
    {
        if (kind == kTunnelFlowInit)
        {
            /* An earlier Finish may have retired the predecessor or this
             * receiver. A transparent predecessor still forwards here. */
            tunnel_t *prev = lineNeighbor(dispatch, line, target, false);
            if (prev == NULL || ! lineTunnelIsAttached(line, prev) || ! freshSlot(line, target))
                return false;
            lineRegisterParticipant(line, target);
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
    ++line->dispatch_depth;
    if (finish)
    {
        /* An earlier received Finish already owns this cleanup. Its later
         * notification will only retire its FIFO position. */
        discard takeTransition(dispatch, line, target);
        line->has_retiring_slots = true;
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
    if (line->is_packet_line && linePendingDispatchCount(line) != 0 && ! tunnelIsActiveForLine(target, line))
        mergePacketBypass(dispatch, line, target);
    dispatch->active = frame.parent;
    if (finish)
        retireParticipant(line, target);
    if (UNLIKELY(! lineIsAlive(line)))
    {
        LOGF("A tunnel destroyed a line during directional dispatch");
        abortProgramNow(1);
    }
    leaveLine(line);
    return true;
}

/* Worker drain settles all remaining participants once, independently of
 * any stale queued notifications for the same line. */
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
        discard deliver(dispatch, t, line, kTunnelFlowFin, upstream, NULL, NULL, NULL, false);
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
        ++line->dispatch_depth;
        tunnel_t *owner = line->dispatch_owner;
        for (tunnel_t *t = lineNeighbor(dispatch, line, owner, true); t != NULL && ! freshSlot(line, t);
             t           = lineNeighbor(dispatch, line, t, true))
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
    while (! tunnelIsActiveForLine(target, entry->line))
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
    tunnel_hop_queue_t    *queue = &tunnel_hop_map_t_insert(dispatch->hops, key, (tunnel_hop_queue_t) {0}).ref->second;
    ++queue->count;
    if (entry->kind == kTunnelFlowInit)
        queue->init = true;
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

static void appendEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    /* A line's entire backlog shares one reference. Its length must not
     * consume the line's fixed-width reference count. */
    if (linePendingDispatchCount(entry->line) == 0)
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
    ++entry->line->dispatch_pending;
    if (entry->upstream)
        ++entry->line->dispatch_upstream;
}

/* A physical bypass on a worker packet line invalidated its hop index. */
static void reindexHops(tunnel_dispatch_t *dispatch)
{
    tunnel_hop_map_t_clear(dispatch->hops);
    for (tunnel_dispatch_entry_t *it = dispatch->head; it != NULL; it = it->next)
    {
        indexEntry(dispatch, it);
        it->line->dispatch_bypass_changed = false;
    }
}

static tunnel_hop_queue_t *findHop(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *target, bool upstream)
{
    if (line->dispatch_bypass_changed)
        reindexHops(dispatch);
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
    const tunnel_hop_queue_t *queue = findHop(dispatch, line, target, upstream);
    return queue == NULL ? 0 : queue->count;
}

/* The open end of a path is unique. An unrelated uninitialized slot
 * cannot claim a pending Init, even if its line has a backlog. */
static bool awaitsInit(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *target)
{
    if (! line->init_queued || ! freshSlot(line, target))
        return false;
    tunnel_t *prev = lineNeighbor(dispatch, line, target, false);
    if (prev == NULL || ! lineTunnelIsAttached(line, prev))
        return false;
    if (dispatch->hops == NULL)
        return dispatch->head->line == line && dispatch->head->start == target;
    const tunnel_hop_queue_t *queue = findHop(dispatch, line, target, true);
    return queue != NULL && queue->init;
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
         t != NULL && ! tunnelIsActiveForLine(t, entry->line);
         t = entry->upstream ? t->next : t->prev)
        if (from == t)
            return true;
    return false;
}

/* A packet transform's remaining input follows its output even when
 * bypass physically joins two destinations across a worker yield. */
static void mergePacketBypass(tunnel_dispatch_t *dispatch, line_t *line, tunnel_t *relay)
{
    assert(line->is_packet_line);
    for (unsigned up = 0; up < 2; ++up)
    {
        size_t remaining = pendingForHop(dispatch, line, relay, up);
        if (remaining == 0)
            continue;

        tunnel_dispatch_entry_t *output = NULL;
        for (tunnel_dispatch_entry_t *it = dispatch->tail, *prev; it != NULL; it = prev)
        {
            prev = it->prev;
            if (it->line != line || it->upstream != up)
                continue;
            if (output == NULL && it->start != relay && isPacketRelayOutput(it, relay))
                output = it;
            else if (output != NULL && it->start == relay)
            {
                unlinkWorkerEntry(dispatch, it);
                linkWorkerEntryAfter(dispatch, output, it);
            }
            if (it->start == relay && --remaining == 0)
                break;
        }
    }
    line->dispatch_bypass_changed = true;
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
        tunnel_hop_queue_t *queue = &value->second;
        if (entry->kind == kTunnelFlowInit)
            queue->init = false;
        if (--queue->count == 0)
            tunnel_hop_map_t_erase_entry(dispatch->hops, value);
    }
    unlinkWorkerEntry(dispatch, entry);
    --dispatch->count;
    assert(line->dispatch_pending != 0 && (! entry->upstream || line->dispatch_upstream != 0));
    --line->dispatch_pending;
    if (entry->upstream)
        --line->dispatch_upstream;
    if (! line->is_packet_line && ! entry->transition && entry->kind == kTunnelFlowInit)
        line->init_queued = false;
    if (linePendingDispatchCount(line) == 0)
    {
        line->dispatch_bypass_changed = false;
        line->has_retiring_slots      = false;
    }
}

/* Queue the original payload without running any receive-side logic. Each
 * entry owns its buffer and optional route until delivery or cancellation.
 * Heap allocation fails fatally on exhaustion. */
static void deferFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, tunnel_flow_kind_t kind,
                      bool upstream, sbuf_t *payload, const tunnel_payload_delivery_t *delivery,
                      tunnel_dispatch_frame_t *busy, bool final_output)
{
    const bool replay = payload != NULL && busy != NULL;
    const bool snapshot =
        line->is_packet_line ||
        (payload != NULL &&
         ((busy != NULL && busy->snapshot) ||
          (addresscontextGetTransportOffer(&line->routing_context.dest_ctx) & kAddressContextTransportUdp) != 0));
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
    entry->final_output = final_output;
    if (payload != NULL)
    {
        const tunnel_dispatch_entry_t *input = dispatch->delivering;
        wloop_t                       *loop  = getCurrentWorker()->loop;
        if (input != NULL && input->kind == kTunnelFlowPayload && input->line == line && input->upstream == upstream)
            entry->payload_time_ms = input->payload_time_ms;
        else if (loop != NULL)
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
            payload != NULL && same_line && frame->upstream != upstream && tunnelIsActiveForLine(entry->sender, line);
    }
    appendEntry(dispatch, entry);
}

static void dispatchBoundary(wloop_t *loop, bool first_pass);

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

static line_t *waitingFor(const tunnel_feedback_t *item)
{
    if (linePendingDispatchCount(item->line) != 0)
        return item->line;
    if (item->companion != NULL && linePendingDispatchCount(item->companion) != 0)
        return item->companion;
    return NULL;
}

/* Park only the first decision on each primary line. Reconsider both
 * backlogs at delivery. Later decisions must not overtake an earlier
 * one whose companion is still waiting for a yielded FIFO position. */
static void scheduleFeedback(worker_t *worker, tunnel_feedback_t *item)
{
    line_t *pending = waitingFor(item);
    if (pending != NULL)
        list_add_tail(&item->node, feedbackQueue(&pending->feedback));
    else
    {
        list_add_tail(&item->node, feedbackQueue(&worker->dispatch.feedback_ready));
        worker->loop->on_boundary = dispatchBoundary;
    }
}

static line_t *unlinkFeedback(tunnel_feedback_t *item)
{
    line_t    *line   = item->line;
    worker_t  *worker = dispatchWorker(line);
    const bool first  = line->decisions.next == &item->order;
    list_del(&item->order);
    if (first)
    {
        list_del(&item->node);
        if (! list_empty(&line->decisions))
            scheduleFeedback(worker, list_first_entry(&line->decisions, tunnel_feedback_t, order));
    }
    *item = (tunnel_feedback_t) {0};
    return line;
}

void tunnelCancelFeedback(tunnel_feedback_t *item)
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
        tunnel_feedback_t *first = list_first_entry(queue, tunnel_feedback_t, node);
        struct list_head  *order = &first->line->decisions;
        while (order->prev != &first->order)
            tunnelCancelFeedback(list_entry(order->prev, tunnel_feedback_t, order));
        tunnelCancelFeedback(first);
    }
}

bool tunnelAfterLinkedFeedback(line_t *line, line_t *companion, tunnel_feedback_t *item, void (*run)(void *),
                               void *userdata)
{
    assert(item != NULL && run != NULL);
    worker_t          *worker   = dispatchWorker(line);
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    wloop_t           *loop     = worker->loop;
    if (dispatch->stopping || loop == NULL || wloopIsQuiescing(loop) || ! lineIsAlive(line) || line->aborting)
        return false;
    if (companion != NULL && (dispatchWorker(companion) != worker || ! lineIsAlive(companion) || companion->aborting))
        return false;
    if (tunnelFeedbackPending(item))
        return item->line == line && item->companion == companion && item->run == run && item->userdata == userdata;

    lineRef(line);
    if (companion != NULL)
        lineRef(companion);
    *item = (tunnel_feedback_t) {.line = line, .companion = companion, .run = run, .userdata = userdata};
    list_add_tail(&item->order, feedbackQueue(&line->decisions));
    if (line->decisions.next == &item->order)
    {
        scheduleFeedback(worker, item);
        if (dispatch->active == NULL && ! dispatch->driving)
            wloopRequestBoundary(loop);
    }
    return true;
}

static void runFeedback(tunnel_dispatch_t *dispatch)
{
    tunnel_feedback_t *item    = list_first_entry(&dispatch->feedback_ready, tunnel_feedback_t, node);
    line_t            *pending = waitingFor(item);
    if (pending != NULL)
    {
        list_move_tail(&item->node, feedbackQueue(&pending->feedback));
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

static void settleEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    line_t *line = entry->line;
    unlinkHead(dispatch, entry);
    dispatch->delivering = entry;
    /* Keep the FIFO reference through the final delivery and settlement.
     * A callback starting a new backlog takes a separate hold in appendEntry. */
    const bool release_line = linePendingDispatchCount(line) == 0;

    if (dispatch->stopping && lineIsAlive(line) && ! line->is_packet_line)
        requestAbort(dispatch, line);

    const bool deliverable = ! dispatch->stopping && lineIsAlive(line) && ! line->aborting &&
                             (! entry->packet_reply || tunnelIsActiveForLine(entry->sender, line));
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
    if (linePendingDispatchCount(line) == 0 && hasFeedbackWaiters(&line->feedback))
        list_splice_tail_init(&line->feedback, feedbackQueue(&dispatch->feedback_ready));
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
    const bool cleanup = loop != NULL && wloopIsQuiescing(loop) && ! dispatch->stopping;
    for (;;)
    {
        dispatch->driving = true;
        while ((dispatch->aborts != NULL || dispatch->head != NULL) && (dispatch->stopping || dispatch->remaining != 0))
        {
            /* Exclusive teardown can settle a late rejection or forward
             * final bytes. Never consume a previously queued ordinary event. */
            const tunnel_dispatch_entry_t *next = dispatch->head;
            if (cleanup && next != NULL && ! next->transition && ! next->final_output &&
                (next->line->is_packet_line || next->kind != kTunnelFlowFin))
                break;
            if (! dispatch->stopping)
                --dispatch->remaining;
            if (dispatch->aborts != NULL)
                settleAbort(dispatch);
            else
                settleEntry(dispatch, dispatch->head);
        }
        dispatch->driving = false;
        /* A decision is an independent producer, so CanStartBatch must be
         * usable here. Its own submissions share this pass's remaining quota. */
        if (dispatch->stopping || cleanup || dispatch->decisions == 0 ||
            ! hasFeedbackWaiters(&dispatch->feedback_ready) || wloopClosePending(loop))
            break;
        --dispatch->decisions;
        runFeedback(dispatch);
    }
    if (loop != NULL)
        loop->on_boundary = NULL;
    if (! dispatch->stopping && ! cleanup && loop != NULL)
    {
        const bool feedback_ready = hasFeedbackWaiters(&dispatch->feedback_ready);
        if (dispatch->head != NULL || dispatch->aborts != NULL || (dispatch->decisions == 0 && feedback_ready))
        {
            if (! wloopDeferPending(&dispatch->wake) && ! wloopDefer(loop, &dispatch->wake, resumeDispatch, worker))
                dispatch->stopping = true;
        }
        // A yielded FIFO can still have independent decisions waiting for the next close pass.
        if (! dispatch->stopping && dispatch->decisions != 0 && feedback_ready)
            loop->on_boundary = dispatchBoundary;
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
        return linePendingDispatchCount(line) == 0;
    if (frame->line != line || frame->upstream != upstream || frame->cleaning)
        return false;

    /* Check every normal receiver, including transparent defaults, before
     * the empty-FIFO fast path. An upstream Finish must also wait for
     * older work that can still extend the path through Init. */
    if (! line->is_packet_line)
        *busy = activeFrame(dispatch, line, start);
    if (*busy != NULL || (finish && upstream && line->dispatch_upstream != 0))
        return false;

    if (linePendingDispatchCount(line) == 0)
        return true;
    /* A queued handoff at this receiver orders both directions. An older
     * input at its neighbor can produce a new forward after the request. */
    if (line->has_retiring_slots && queuedTransition(dispatch, line, start) != NULL)
        return false;
    return pendingForHop(dispatch, line, resolveTarget(start, line, upstream), upstream) == 0;
}

static tunnel_payload_result_t submitFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line,
                                          tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload, bool *admitted,
                                          const tunnel_payload_delivery_t *delivery)
{
    /* A retired receiver can never rejoin. For a fresh slot only a valid
     * pending Init permits Payload, and that Init must run first. */
    const bool finish    = kind == kTunnelFlowFin && ! line->is_packet_line;
    const bool wait_init = kind == kTunnelFlowPayload && ! line->is_packet_line && ! lineTunnelIsAttached(line, start);
    if ((finish && ! lineTunnelIsAttached(line, start)) || (wait_init && ! awaitsInit(dispatch, line, start)))
    {
        discardPayload(line, payload);
        return kTunnelPayloadRefused;
    }

    tunnel_dispatch_frame_t *busy = NULL;
    if (wait_init || ! canEnter(dispatch, start, line, upstream, finish, &busy))
    {
        /* A direct owner can flush final bytes through an attached
         * companion (e.g. PacketsToStream) during exclusive cleanup. The
         * handoff must still wait for the active line to unwind. A fresh
         * reversal or Init would have no service turn. The stop request
         * itself does not change effective loop admission. */
        const wloop_t *loop         = getCurrentWorker()->loop;
        const bool     final_output = ! finish && ! dispatch->stopping && loop != NULL && wloopIsQuiescing(loop);
        const tunnel_dispatch_frame_t *frame = dispatch->active;
        if (final_output && (kind != kTunnelFlowPayload || wait_init || line->is_packet_line || frame == NULL ||
                             frame->cleaning || frame->line == line || frame->upstream != upstream ||
                             (frame->kind != kTunnelFlowPayload && ! frame->may_forward_finish)))
        {
            discardPayload(line, payload);
            return kTunnelPayloadRefused;
        }
        deferFlow(dispatch, start, line, kind, upstream, payload, delivery, busy, final_output);
        if (admitted != NULL)
            *admitted = true;
        return kTunnelPayloadQueued;
    }

    const bool pin_packet = line->is_packet_line && line->dispatch_depth == 0;
    if (pin_packet)
        lineRef(line);
    const bool delivered = deliver(dispatch, start, line, kind, upstream, payload, admitted, delivery, false);
    if (pin_packet)
        lineUnref(line);
    return delivered ? kTunnelPayloadInline : kTunnelPayloadRefused;
}

static void dispatchBoundary(wloop_t *loop, bool first_pass)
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
    if (first_pass)
    {
        dispatch->remaining = wloopDeferPending(&dispatch->wake) ? 0 : kTunnelDispatchQuantum;
        dispatch->decisions = kTunnelDispatchQuantum;
    }
    if (wloopIsQuiescing(loop))
        drive(worker); // Only ordered cleanup, without granting normal authority.
    else
        discard wloopInvokeNormalCallback(loop, drive, worker);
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
        if (loop != NULL)
            loop->on_boundary = dispatchBoundary;
        else
        {
            // Exclusive startup or a detached worker has no deferred turn.
            dispatch->remaining = UINT_MAX;
            drive(worker);
        }
    }
    wloopLeaveOperation(loop);
}

static void finishSide(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line, bool upstream)
{
    if (! upstream && self == line->dispatch_owner)
        return;
    tunnel_t *target = lineNeighbor(dispatch, line, self, upstream);
    if (target != NULL)
        discard submitFlow(dispatch, target, line, kTunnelFlowFin, upstream, NULL, NULL, NULL);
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
    assert(lineTunnelIsAttached(line, self) && tunnelIsActiveForLine(self, line));
    ++line->dispatch_depth;
    line->has_retiring_slots = true;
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
        disableProtocol(line, self);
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
    line->has_retiring_slots = true;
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
    if (self == line->dispatch_owner || self->next == NULL || lineNeighbor(dispatch, line, self, false) == NULL)
        return false;
    tunnel_t *next = lineNeighbor(dispatch, line, self, true);
    if (next != NULL)
        return next == self->next;

    /* A final upstream batch can complete a delayed gate after quiescence
     * refused the next Init. Release the gate's state without extending
     * the selected path. Its incoming Finish will stop at this relay. */
    const tunnel_dispatch_frame_t *frame = dispatch->active;
    return dispatch->stopping && frame != NULL && frame->line == line && frame->kind == kTunnelFlowPayload &&
           frame->upstream && freshSlot(line, self->next);
}

static void requestTransition(tunnel_t *self, line_t *line, TunnelLineCleanup cleanup, slot_transition_t request)
{
    worker_t                *worker   = dispatchWorker(line);
    tunnel_dispatch_t       *dispatch = &worker->dispatch;
    tunnel_dispatch_frame_t *active   = dispatch->active;
    if (UNLIKELY(line->is_packet_line || line->dispatch_owner == NULL || (active != NULL && active->target != self)))
    {
        LOGF("A tunnel can retire only its own slot on a managed normal line");
        abortProgramNow(1);
    }
    if (UNLIKELY(request == kTransitionTransparent && ! canMakeTransparent(dispatch, self, line)))
    {
        LOGF("Only a middle relay can become transparent");
        abortProgramNow(1);
    }
    if (! lineTunnelIsAttached(line, self) || ! tunnelIsActiveForLine(self, line))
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
    if (UNLIKELY(frame->kind == kTunnelFlowFin))
    {
        LOGF("A received Finish retires its own slot on return");
        abortProgramNow(1);
    }

    if (request > frame->pending.kind)
        frame->pending = action;
    line->has_retiring_slots = true;
    if (frame->cleaning)
        return;

    if (active == NULL)
        wloopEnterOperation();
    settleTransition(dispatch, frame);
    if (active == NULL)
        leaveDispatch(worker);
}

static void closeFrom(tunnel_t *self, line_t *line, TunnelLineCleanup cleanup)
{
    requestTransition(self, line, cleanup, kTransitionClose);
}

static void makeTransparent(tunnel_t *self, line_t *line, TunnelLineCleanup cleanup)
{
    requestTransition(self, line, cleanup, kTransitionTransparent);
}

const tunnel_line_ops_t tunnelLineOps = {
    .close             = closeFrom,
    .make_transparent  = makeTransparent,
    .bypass_packet     = bypassPacket,
    .retiring          = slotRetiring,
    .neighbor_attached = neighborAttached,
};

static tunnel_payload_result_t dispatchDirectional(worker_t *worker, tunnel_t *start, line_t *line,
                                                   tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                                                   tunnel_t *sender, bool *admitted,
                                                   const tunnel_payload_delivery_t *delivery)
{
    if (! line->is_packet_line)
    {
        if (UNLIKELY(line->dispatch_owner == NULL))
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

    if (kind == kTunnelFlowFin && ! line->is_packet_line)
    {
        /* Origination belongs to tunnelCloseFrom(). A recipient can only
         * forward the same Finish once, away from its sender. */
        if (frame == NULL || frame->line != line || ! frame->may_forward_finish || frame->upstream != upstream)
            return kTunnelPayloadRefused;
        frame->may_forward_finish = false;
    }

    const bool local = ! line->is_packet_line && frame != NULL && frame->line == line;
    /* A running callback may complete its batch despite a companion's
     * request. Only the forwarding defaults may emit from a transparent
     * slot. Independent producers need their own protocol permission. */
    const bool stale_local =
        local && (frame->cleaning || (! frame->transparent && ! tunnelIsActiveForLine(frame->target, line)));
    const bool stale_sender = ! line->is_packet_line && sender != NULL && (! local || sender != frame->target) &&
                              ! lineCanStartWork(line, sender);
    /* A received Finish can flush bounded final bytes in its own direction
     * before it forwards Finish. During shutdown preserve that write path. */
    const bool terminal_write = local && kind == kTunnelFlowPayload && frame->upstream == upstream &&
                                (frame->may_forward_finish || frame->kind == kTunnelFlowPayload);
    if (! lineIsAlive(line) || line->aborting || stale_local || stale_sender ||
        ((dispatch->stopping || (local && frame->kind == kTunnelFlowFin)) && kind != kTunnelFlowFin &&
         ! terminal_write))
    {
        discardPayload(line, payload);
        return kTunnelPayloadRefused;
    }
    if (! line->is_packet_line)
    {
        if (kind == kTunnelFlowInit)
        {
            if (! selectEdge(dispatch, line, sender == NULL ? start->prev : sender, start))
                return kTunnelPayloadRefused;
        }
        else if (sender != NULL)
        {
            start = lineNeighbor(dispatch, line, sender, upstream);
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

void tunnelDispatchDirectional(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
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
    assert(dispatch->active == NULL && ! dispatch->driving);
    dispatch->stopping = true;
    if (worker->loop != NULL)
        worker->loop->on_boundary = NULL;
    cancelFeedbackQueue(&dispatch->feedback_ready);
    for (tunnel_dispatch_entry_t *it = dispatch->head; it != NULL; it = it->next)
        cancelFeedbackQueue(&it->line->feedback);
    if (wloopDeferPending(&dispatch->wake))
        discard wloopDeferCancel(worker->loop, &dispatch->wake);
}

void tunnelDispatchDrain(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(dispatch->stopping && ! wloopDeferPending(&dispatch->wake));
    dispatch->draining = true;
    wloopEnterOperation();
    drive(worker);
    wloopLeaveOperation(worker->loop);
    assert(dispatch->head == NULL && dispatch->tail == NULL && dispatch->hops == NULL &&
           dispatch->transitions == NULL && dispatch->aborts == NULL && dispatch->count == 0 &&
           ! hasFeedbackWaiters(&dispatch->feedback_ready));
    discard dispatch;
}
