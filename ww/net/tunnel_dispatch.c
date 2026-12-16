#include "tunnel_dispatch.h"
#include "buffer_budget.h"
#include "line.h"
#include "loggers/internal_logger.h"
#include "whash.h"

static atomic_log_rate_limiter_t dispatch_limit_log;

static_assert(kTunnelDispatchEntryLimit + kTunnelDispatchControlReserve + 2 * kMaxChainLen <= UINT16_MAX,
              "Per-line pending count must include every packet terminal reservation");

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

/* All frames on the stack share a line and direction. A replay to self
 * can nest a second handler using the very same protocol state. */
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
} tunnel_dispatch_frame_t;

typedef struct tunnel_dispatch_entry_s
{
    struct tunnel_dispatch_entry_s *prev, *next; // Worker FIFO
    line_t                         *line;
    tunnel_t                       *start;
    tunnel_t                       *sender;
    sbuf_t                         *payload;
    buffer_budget_cost_t            cost;
    tunnel_flow_kind_t              kind;
    bool                            upstream;
    bool                            transition; // Ordered notification. The worker owns the underlying request.
    bool                            packet_reply;
    bool                            has_route;
    routing_context_t               route;
} tunnel_dispatch_entry_t;

/* FIFO removal always happens at the head. Only counts are needed to
 * decide whether a synchronous send would pass another delivery. */
typedef struct tunnel_hop_key_s
{
    const line_t *line;
    size_t        slot;
} tunnel_hop_key_t;

typedef struct tunnel_hop_queue_s
{
    size_t count;
    size_t finishes;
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

/* Exact (line, tunnel) cleanup obligations must survive a full queue and
 * worker drain. Keep them separate from their cancellable FIFO positions
 * and from the hop index rebuilt on a packet bypass. */
#define i_type tunnel_transition_map_t
#define i_key  tunnel_hop_key_t
#define i_val  transition_request_t
#define i_eq   sameHop
#define i_hash hashHop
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
        lineDestroy(line);
}

static void leaveLine(line_t *line)
{
    assert(line->dispatch_depth != 0);
    --line->dispatch_depth;
    if (line->dispatch_depth == 0 && linePendingDispatchCount(line) == 0)
        line->has_retiring_slots = false;
    releaseIfRetired(line);
}

static tunnel_dispatch_frame_t *outermostFrame(const tunnel_dispatch_t *dispatch, const line_t *line,
                                               const tunnel_t *target)
{
    tunnel_dispatch_frame_t *outer = NULL;
    for (tunnel_dispatch_frame_t *frame = dispatch->active; frame != NULL; frame = frame->parent)
        if (frame->line == line && frame->target == target)
            outer = frame;
    return outer;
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
    const tunnel_dispatch_frame_t *frame    = outermostFrame(dispatch, line, t);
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
        outermostFrame(&worker->dispatch, line, t) == NULL)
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

bool tunnelDispatchCanStartBatch(const line_t *line)
{
    const tunnel_dispatch_t *dispatch = &dispatchWorker(line)->dispatch;
    return ! dispatch->stopping && lineIsAlive(line) && ! line->aborting && dispatch->active == NULL &&
           ! dispatch->driving && linePendingDispatchCount(line) == 0;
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

static void deliver(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream,
                    sbuf_t *payload)
{
    const bool finish = ! line->is_packet_line && kind == kTunnelFlowFin;
    tunnel_t  *target = resolveTarget(start, line, upstream);
    if (! line->is_packet_line)
    {
        if (kind == kTunnelFlowInit)
        {
            /* An earlier Finish may have retired the predecessor or this
             * receiver. A transparent predecessor still forwards here. */
            if (target->prev == NULL || ! lineTunnelIsAttached(line, target->prev) ||
                ! tunnelIsActiveForLine(target, line) || lineTunnelIsAttached(line, target))
                return;
            lineRegisterParticipant(line, target);
        }
        else if (! lineTunnelIsAttached(line, target))
        {
            /* The receiving endpoint can detach independently before its
             * terminal notice or an earlier accepted write reaches it. */
            discardPayload(line, payload);
            return;
        }
    }

    tunnel_dispatch_frame_t frame = {.parent             = dispatch->active,
                                     .line               = line,
                                     .target             = target,
                                     .upstream           = upstream,
                                     .transparent        = tunnelIsTransparentForLine(target, line),
                                     .may_forward_finish = finish,
                                     .kind               = kind};
    assert(frame.parent == NULL ||
           (frame.parent->line == line && frame.parent->upstream == upstream && ! frame.parent->cleaning));
    dispatch->active = &frame;
    ++line->dispatch_depth;
    if (finish)
    {
        /* An earlier received Finish already owns this cleanup. Its later
         * notification will only drop the FIFO reference. */
        discard takeTransition(dispatch, line, target);
        line->has_retiring_slots = true;
    }
    invokeFlow(&frame, payload);
    if (frame.pending.kind != kTransitionNone)
        settleTransition(dispatch, &frame);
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
}

/* A failed stream admission cannot silently lose a byte or a control event.
 * Record cleanup on the line itself. It must still be possible to finish an
 * unrelated line when every queue entry and every buffer credit is in use. */
static void requestAbort(tunnel_dispatch_t *dispatch, line_t *line)
{
    if (line->aborting)
        return;

    lineRef(line);
    line->aborting = true;
    /* Keep the tail of a circular FIFO. A new refusal must never pass
     * an older line, even when cleanup itself produces more refusals. */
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
        deliver(dispatch, t, line, kTunnelFlowFin, upstream, NULL);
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
        for (tunnel_t *t = owner->next; t != NULL; t = t->next)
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
        if (outermostFrame(dispatch, entry->line, target) != NULL)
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
    if (entry->kind == kTunnelFlowFin)
        ++queue->finishes;
}

/* Moving an entry within the worker FIFO leaves its ownership, queue
 * credit and position relative to the other inputs for its hop intact. */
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
    /* A single deferred reply needs no table. Build the index only when
     * the worker actually has multiple destinations or queued siblings. */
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
        if (entry->kind == kTunnelFlowFin)
            --queue->finishes;
        if (--queue->count == 0)
            tunnel_hop_map_t_erase_entry(dispatch->hops, value);
    }
    unlinkWorkerEntry(dispatch, entry);
    --dispatch->count;
    assert(line->dispatch_pending != 0 && (! entry->upstream || line->dispatch_upstream != 0));
    --line->dispatch_pending;
    if (entry->upstream)
        --line->dispatch_upstream;
    if (linePendingDispatchCount(line) == 0)
    {
        line->dispatch_bypass_changed = false;
        line->has_retiring_slots      = false;
    }
    bufferbudgetRelease(&dispatch->budget, entry->cost);
}

/* The dispatcher takes ownership of the payload on every path. */
static void deferFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, tunnel_flow_kind_t kind,
                      bool upstream, sbuf_t *payload)
{
    /* Leave room for packet lifecycle events and ordered terminal notices
     * even if ordinary traffic fills every slot. */
    const bool   control = kind == kTunnelFlowFin || (line->is_packet_line && kind != kTunnelFlowPayload);
    const size_t limit   = kTunnelDispatchEntryLimit + (control ? kTunnelDispatchControlReserve : 0);
    if (dispatch->count >= limit)
    {
        if (! line->is_packet_line || kind != kTunnelFlowFin)
            goto refused;

        /* There is no stream abort for a chain-owned line. Even at capacity
         * it owes terminal delivery once per recipient and direction. */
        const tunnel_hop_queue_t *queue = findHop(dispatch, line, resolveTarget(start, line, upstream), upstream);
        if (queue != NULL && queue->finishes != 0)
            return;
    }

    /* A normal UDP producer can change either endpoint on every handoff.
     * The destination offer describes this leg, even when ingress used TCP.
     * Normal Init and control callbacks must use the live line context. */
    const routing_context_t *route = &line->routing_context;
    const bool               snapshot =
        line->is_packet_line ||
        (payload != NULL && (addresscontextGetTransportOffer(&route->dest_ctx) & kAddressContextTransportUdp) != 0);
    buffer_budget_cost_t cost = {0};
    if (payload != NULL)
    {
        if (dispatch->budget.limits.charge == 0)
            bufferbudgetInit(&dispatch->budget,
                             (buffer_budget_cost_t) {kTunnelDispatchByteLimit, kTunnelDispatchChargeLimit});
        if (! bufferbudgetTryGetCost(payload, &cost))
            goto refused;
        if (snapshot)
        {
            const size_t extra = sizeof(*route) + addresscontextSnapshotNameBytes(&route->src_ctx) +
                                 addresscontextSnapshotNameBytes(&route->dest_ctx);
            if (extra > SIZE_MAX - cost.charge)
                goto refused;
            cost.charge += extra;
        }
        if (! bufferbudgetTryAcquire(&dispatch->budget, cost))
            goto refused;
    }

    lineRef(line);
    tunnel_dispatch_entry_t *entry = memoryAllocateZero(sizeof(*entry));
    entry->start                   = start;
    entry->line                    = line;
    entry->kind                    = kind;
    entry->upstream                = upstream;
    entry->payload                 = payload;
    entry->cost                    = cost;
    entry->has_route               = snapshot;
    if (snapshot)
    {
        entry->route = (routing_context_t) {
            .src_ctx             = addresscontextSnapshot(&route->src_ctx),
            .dest_ctx            = addresscontextSnapshot(&route->dest_ctx),
            .local_listener_port = route->local_listener_port,
            .peer_source_port    = route->peer_source_port,
        };
    }
    if (line->is_packet_line)
    {
        const tunnel_dispatch_frame_t *frame     = dispatch->active;
        const bool                     same_line = frame != NULL && frame->line == line;
        entry->sender                            = same_line ? frame->target : NULL;
        entry->packet_reply =
            payload != NULL && same_line && frame->upstream != upstream && tunnelIsActiveForLine(entry->sender, line);
    }
    appendEntry(dispatch, entry);
    return;

refused:
    if (atomicLogRateLimiterShouldLog(&dispatch_limit_log, 5000))
        LOGW("Tunnel dispatch limit reached on worker %u (entries=%zu, bytes=%zu, charge=%zu), %s",
             (unsigned) lineGetWID(line),
             dispatch->count,
             dispatch->budget.used.bytes,
             dispatch->budget.used.charge,
             line->is_packet_line ? "dropping packet event" : "closing stream");
    discardPayload(line, payload);
    if (! line->is_packet_line)
        requestAbort(dispatch, line);
}

static void releaseEntry(tunnel_dispatch_entry_t *entry)
{
    if (entry->has_route)
    {
        addresscontextReset(&entry->route.src_ctx);
        addresscontextReset(&entry->route.dest_ctx);
    }
    lineUnref(entry->line);
    memoryFree(entry);
}

static void settleEntry(tunnel_dispatch_t *dispatch, tunnel_dispatch_entry_t *entry)
{
    line_t *line = entry->line;
    unlinkHead(dispatch, entry);

    if (dispatch->stopping && lineIsAlive(line) && ! line->is_packet_line)
        requestAbort(dispatch, line);

    const bool deliverable = ! dispatch->stopping && lineIsAlive(line) && ! line->aborting &&
                             (! entry->packet_reply || tunnelIsActiveForLine(entry->sender, line));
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
    else if (entry->has_route)
    {
        /* The callback may replace either name or forward to another queue.
         * Reclaim its final context and restore the producer's live route. */
        routing_context_t saved = line->routing_context;
        line->routing_context   = entry->route;
        deliver(dispatch, entry->start, line, entry->kind, entry->upstream, entry->payload);
        entry->route          = line->routing_context;
        line->routing_context = saved;
    }
    else
        deliver(dispatch, entry->start, line, entry->kind, entry->upstream, entry->payload);

    releaseEntry(entry);
}

static void drive(void *userdata)
{
    worker_t          *worker   = userdata;
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(currentThreadOwnsWorker(worker->wid) && dispatch->active == NULL && ! dispatch->driving);
    dispatch->driving     = true;
    unsigned remaining    = kTunnelDispatchQuantum;
    bool     prefer_abort = true;
    while (dispatch->aborts != NULL || dispatch->head != NULL)
    {
        if (! dispatch->stopping && remaining == 0)
        {
            /* The loop polls without sleeping for deferred work. Only this
             * one wakeup is cancellable. The worker still owns the queue. */
            if (! wloopDefer(worker->loop, &dispatch->wake, drive, worker))
                dispatch->stopping = true;
            break;
        }
        if (! dispatch->stopping)
            --remaining;
        /* Alternate when both queues have work so repeated refusals
         * cannot starve admitted events. Drain keeps cleanup priority. */
        if (dispatch->aborts != NULL && (prefer_abort || dispatch->head == NULL || dispatch->stopping))
        {
            settleAbort(dispatch);
            prefer_abort = false;
        }
        else
        {
            settleEntry(dispatch, dispatch->head);
            prefer_abort = true;
        }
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
    dispatch->driving = false;
}

/* New roots respect the whole line's backlog. Inside a traversal only a
 * same-line forward may enter. Never pump the FIFO from a callback, even
 * when the send is waiting behind earlier work for this exact receiver. */
static bool canEnter(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, bool upstream, bool finish)
{
    const tunnel_dispatch_frame_t *frame = dispatch->active;
    if (frame == NULL)
        return linePendingDispatchCount(line) == 0;
    if (frame->line != line || frame->upstream != upstream || frame->cleaning)
        return false;

    /* An upstream Finish cannot retire the predecessor of an older Init.
     * No Finish can enter a handler still using its own protocol slot. */
    if (finish && ((upstream && line->dispatch_upstream != 0) || outermostFrame(dispatch, line, start) != NULL))
        return false;

    if (linePendingDispatchCount(line) == 0)
        return true;
    /* A queued handoff at this receiver orders both directions. An older
     * input at its neighbor can produce a new forward after the request. */
    if (line->has_retiring_slots && queuedTransition(dispatch, line, start) != NULL)
        return false;
    return pendingForHop(dispatch, line, resolveTarget(start, line, upstream), upstream) == 0;
}

static void submitFlow(tunnel_dispatch_t *dispatch, tunnel_t *start, line_t *line, tunnel_flow_kind_t kind,
                       bool upstream, sbuf_t *payload)
{
    /* Local and forwarded Finish stop at the same boundary. A late Init
     * behind this Finish cannot attach, so reserve no entry for its slot. */
    const bool finish = kind == kTunnelFlowFin && ! line->is_packet_line;
    if (finish && ! lineTunnelIsAttached(line, start))
        return;

    if (! canEnter(dispatch, start, line, upstream, finish))
    {
        deferFlow(dispatch, start, line, kind, upstream, payload);
        return;
    }

    const bool pin_packet = line->is_packet_line && line->dispatch_depth == 0;
    if (pin_packet)
        lineRef(line);
    deliver(dispatch, start, line, kind, upstream, payload);
    if (pin_packet)
        lineUnref(line);
}

static void drainAtBoundary(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    /* A synchronous resource close during quiescence must not settle
     * unrelated lines before the coordinator releases this worker to drain. */
    if (dispatch->stopping && workerGetLifecycle(worker) < kWorkerLifecycleDrainRequested)
        return;
    if (dispatch->active == NULL && ! dispatch->driving && ! wloopDeferPending(&dispatch->wake) &&
        (dispatch->head != NULL || dispatch->aborts != NULL))
        drive(worker);
}

static void finishSide(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line, bool upstream)
{
    tunnel_t *target = upstream ? self->next : self->prev;
    if (target != NULL)
        submitFlow(dispatch, target, line, kTunnelFlowFin, upstream, NULL);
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

/* The position is bounded like a Finish. Store cleanup first, once per
 * live slot. If even control capacity is exhausted, the intrusive abort
 * list keeps the line and the forced walk still runs that destructor. */
static void deferTransition(tunnel_dispatch_t *dispatch, tunnel_t *self, line_t *line, transition_request_t request)
{
    if (dispatch->transitions == NULL)
        dispatch->transitions = memoryAllocateZero(sizeof(*dispatch->transitions));
    const tunnel_hop_key_t key      = transitionKey(line, self);
    bool                   inserted = tunnel_transition_map_t_insert(dispatch->transitions, key, request).inserted;
    assert(inserted);
    discard inserted;
    line->has_retiring_slots = true;
    if (line->aborting || dispatch->stopping ||
        dispatch->count >= kTunnelDispatchEntryLimit + kTunnelDispatchControlReserve)
    {
        requestAbort(dispatch, line);
        return;
    }

    lineRef(line);
    tunnel_dispatch_entry_t *entry = memoryAllocateZero(sizeof(*entry));
    entry->line                    = line;
    entry->start                   = self;
    entry->transition              = true;
    appendEntry(dispatch, entry);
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
    if (UNLIKELY(request == kTransitionTransparent &&
                 (self == line->dispatch_owner || self->prev == NULL || self->next == NULL)))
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

    /* A self-directed callback can have several matching frames. Leave
     * the state intact for every caller that will resume on this stack. */
    tunnel_dispatch_frame_t  local = {.line = line, .target = self};
    tunnel_dispatch_frame_t *frame = active == NULL ? &local : outermostFrame(dispatch, line, self);
    assert(frame != NULL);
    if (frame->kind == kTunnelFlowFin)
    {
        if (UNLIKELY(frame == active))
        {
            LOGF("A received Finish retires its own slot on return");
            abortProgramNow(1);
        }
        return;
    }

    if (request > frame->pending.kind)
        frame->pending = action;
    line->has_retiring_slots = true;
    if (frame->cleaning || (active != NULL && frame != active))
        return;

    settleTransition(dispatch, frame);
    drainAtBoundary(worker);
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
    .close            = closeFrom,
    .make_transparent = makeTransparent,
    .bypass_packet    = bypassPacket,
    .retiring         = slotRetiring,
};

void tunnelDispatchDirectional(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                               tunnel_t *sender)
{
    worker_t *worker = dispatchWorker(line);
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
            return;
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
        return;
    }
    submitFlow(dispatch, start, line, kind, upstream, payload);
    drainAtBoundary(worker);
}

void tunnelDispatchQuiesce(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(dispatch->active == NULL && ! dispatch->driving);
    dispatch->stopping = true;
    if (wloopDeferPending(&dispatch->wake))
        discard wloopDeferCancel(worker->loop, &dispatch->wake);
}

void tunnelDispatchDrain(worker_t *worker)
{
    tunnel_dispatch_t *dispatch = &worker->dispatch;
    assert(dispatch->stopping && ! wloopDeferPending(&dispatch->wake));
    drive(worker);
    assert(dispatch->head == NULL && dispatch->tail == NULL && dispatch->hops == NULL &&
           dispatch->transitions == NULL && dispatch->aborts == NULL && dispatch->count == 0);
    bufferbudgetAssertEmpty(&dispatch->budget);
}
