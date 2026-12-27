#include "ConnectionStripeCommon/stripe.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

typedef struct stripe_session_s stripe_session_t;
typedef struct stripe_line_s    stripe_line_t;

typedef struct stripe_id_s
{
    uint8_t  bytes[16];
    uint64_t hash;
} stripe_id_t;

static size_t stripeIdHash(const stripe_id_t *id)
{
    return (size_t) id->hash;
}
static bool stripeIdEqual(const stripe_id_t *a, const stripe_id_t *b)
{
    return memoryCompare(a->bytes, b->bytes, sizeof(a->bytes)) == 0;
}

#define i_type stripe_map_t
#define i_key  stripe_id_t
#define i_val  stripe_session_t *
#define i_hash stripeIdHash
#define i_eq   stripeIdEqual
#include "stc/hmap.h"
#undef i_type
#undef i_key
#undef i_val
#undef i_hash
#undef i_eq

typedef struct stripe_worker_s
{
    stripe_map_t        sessions;
    stripe_session_t   *head;
    stripe_line_t      *pending;
    local_idle_table_t *timers;
    uint32_t            session_count;
    uint32_t            pending_count;
    bool                quiesced;
} stripe_worker_t;

typedef struct stripe_state_s
{
    const stripe_output_t *output;
    stripe_endpoint_role_t role;
    stripe_worker_t       *workers;
    uint64_t               hash_seed;
    uint32_t               receive_window;
    uint32_t               max_buffered;
    uint32_t               setup_timeout;
    uint32_t               drain_timeout;
    uint32_t               max_sessions;
    uint32_t               max_pending;
    uint16_t               connections;
    wid_t                  worker_count;
} stripe_state_t;

struct stripe_line_s
{
    stripe_session_t       *session;
    line_t                 *line;
    tunnel_t               *tunnel;
    stripe_line_t          *pending_prev;
    stripe_line_t          *pending_next;
    local_idle_item_t      *deadline;
    tunnel_feedback_wait_t  handoff;
    splice_frame_reader_t   reader;
    uint8_t                 intro[kStripeJoinSize];
    uint16_t                intro_have;
    uint16_t                index;
    stripe_line_role_t      role;
    bool                    pending;
    bool                    paused;
    bool                    client_join_pending;
    bool                    retiring;
};

typedef struct stripe_record_s
{
    sbuf_t  *body;
    uint64_t offset;
    uint64_t index;
} stripe_record_t;

struct stripe_session_s
{
    tunnel_t         *tunnel;
    stripe_worker_t  *worker;
    stripe_session_t *prev;
    stripe_session_t *next;
    buffer_pool_t    *pool;
    stripe_id_t       id;
    line_t           *application;
    line_t           *lanes[kStripeMaxConnections];
    stripe_record_t   records[kStripeFrameWindow];
    /* End offset of each outstanding outgoing record, used to validate credit. */
    uint64_t                    sent_ends[kStripeFrameWindow];
    buffer_budget_t             tx_budget;
    buffer_queue_t              tx_queue;
    sbuf_t                     *tx_active;
    buffer_budget_reservation_t tx_reservation;
    local_idle_item_t          *setup_deadline;
    local_idle_item_t          *drain_deadline;
    wloop_deferred_t            finish_deferred;
    wloop_deferred_t            pump_deferred;
    tunnel_feedback_wait_t      input_drained;
    uint64_t                    tx_accepted;
    uint64_t                    tx_offset;
    uint64_t                    tx_index;
    uint64_t                    tx_ack_offset;
    uint64_t                    tx_ack_index;
    uint64_t                    rx_offset;
    uint64_t                    rx_index;
    uint64_t                    rx_ack_offset;
    uint64_t                    rx_ack_index;
    uint64_t                    rx_final_offset;
    uint64_t                    rx_final_index;
    uint32_t                    peer_window;
    uint16_t                    count;
    uint16_t                    joined;
    uint16_t                    attached;
    uint16_t                    cursor;
    uint16_t                    padding;
    wid_t                       wid;
    bool                        notifications_done : 1;
    bool                        ready_pending : 1;
    bool                        ready : 1;
    bool                        established : 1;
    bool                        source_paused : 1;
    bool                        receive_paused : 1;
    bool                        local_close : 1;
    bool                        close_sent : 1;
    bool                        close_acked : 1;
    bool                        remote_close : 1;
    bool                        remote_acked : 1;
    bool                        closed : 1;
};

static void stripePump(stripe_session_t *s);
static void stripeAbort(stripe_session_t *s, const char *reason);

static stripe_state_t *stripeState(tunnel_t *t)
{
    return tunnelGetState(t);
}

static void stripeRemoveDeadline(local_idle_item_t **slot)
{
    local_idle_item_t *item = *slot;
    if (item)
    {
        *slot = NULL;
        discard localidletableRemoveIdleItem(item->table, item);
    }
}

static stripe_worker_t *stripeWorker(tunnel_t *t, wid_t wid)
{
    stripe_state_t *ts = stripeState(t);
    assert(workerWIDIsRegistered(wid) && wid < ts->worker_count);
    return &ts->workers[wid];
}

static bool stripeTryInitTimers(stripe_worker_t *w, wid_t wid)
{
    assert(! w->quiesced);
    if (! w->timers)
        w->timers = localIdleTableTryCreate(getWorkerLoop(wid));
    return w->timers != NULL;
}

static void stripeUnlinkPending(stripe_line_t *ls)
{
    stripeRemoveDeadline(&ls->deadline);
    if (! ls->pending)
        return;
    stripe_worker_t *w = stripeWorker(ls->tunnel, lineGetWID(ls->line));
    if (ls->pending_prev)
        ls->pending_prev->pending_next = ls->pending_next;
    else
        w->pending = ls->pending_next;
    if (ls->pending_next)
        ls->pending_next->pending_prev = ls->pending_prev;
    assert(w->pending_count);
    --w->pending_count;
    ls->pending      = false;
    ls->pending_prev = ls->pending_next = NULL;
}

// Keep the group key reserved until every initiated close has settled. A
// cross-line request can still lose to an earlier received Finish.
static void stripeReleaseInventory(stripe_session_t *s)
{
    if (! s->notifications_done || s->attached != 0)
        return;
    assert(s->closed);
    stripe_worker_t *w = s->worker;
    stripe_map_t_erase(&w->sessions, s->id);
    if (s->prev)
        s->prev->next = s->next;
    else
        w->head = s->next;
    if (s->next)
        s->next->prev = s->prev;
    assert(w->session_count);
    --w->session_count;
    memoryFree(s);
}

static void stripeMemberReady(void *userdata)
{
    stripePump(userdata);
}

/* Each member has one output direction. A blocked application holds its
 * receive window. A blocked transport holds just that lane, leaving other
 * members available even when no new input arrives. */
static bool stripeOutputPending(stripe_line_t *ls)
{
    if (tunnelFeedbackPending(&ls->handoff))
        return true;
    const bool upstream = ls->role == stripeState(ls->tunnel)->output->owned_line_role;
    if (! tunnelCanSend(ls->tunnel, ls->line, upstream))
        return true; // Exact membership is settling through Finish or Abort.
    tunnel_decision_kind_t kind;
    if (upstream && ! tunnelNeighborIsAttached(ls->tunnel, ls->line, true))
        kind = kTunnelDecisionInit;
    else if (tunnelPayloadPending(ls->line, upstream))
        kind = kTunnelDecisionDelivery;
    else if (tunnelPressurePending(ls->tunnel, ls->line, upstream))
        kind = kTunnelDecisionPressure;
    else
        return false;
    const bool waiting =
        tunnelDecide(ls->tunnel, ls->line, upstream, kind, false, &ls->handoff, stripeMemberReady, ls->session);
    discard waiting; // Worker Stop settles the inventory if admission closes.
    return true;
}

static void stripeLineClear(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    stripe_line_t *ls = lineGetState(line, t);
    stripe_session_t *s  = ls->session;
    if (reason == kLineCleanupAbort && s && ! ls->retiring && ! s->closed)
    {
        // A failed handoff or a canceled Init has no Finish callback.
        // Our attachment keeps the registry entry through sibling cleanup.
        if (ls->role == kStripeApplicationLine)
            s->application = NULL;
        else
            s->lanes[ls->index] = NULL;
        stripeAbort(s, "member aborted");
    }
    tunnelCancelFeedback(&ls->handoff);
    stripeUnlinkPending(ls);
    if (spliceframereaderIsAttached(&ls->reader))
        spliceframereaderDestroy(&ls->reader);
    lineZeroState(ls, sizeof(*ls));
    if (s != NULL)
    {
        assert(s->attached != 0);
        --s->attached;
        stripeReleaseInventory(s);
    }
}

static void stripeRetireLine(tunnel_t *t, line_t *line)
{
    if (line == NULL)
        return;
    // The slot and its reader belong to the exact line until cleanup.
    lineRef(line);
    stripe_line_t *ls = lineGetState(line, t);
    tunnelCancelFeedback(&ls->handoff);
    ls->retiring      = true;
}

static void stripeNotifyRetiredLine(tunnel_t *t, line_t **slot)
{
    line_t *line = *slot;
    *slot        = NULL;
    if (line == NULL)
        return;
    if (lineCanStartWork(line, t))
        tunnelCloseFrom(t, line);
    lineUnref(line);
}

static void stripeDrainFinish(stripe_session_t *s)
{
    assert(currentThreadOwnsWorker(s->wid) && s->closed && ! s->notifications_done &&
           ! wloopDeferPending(&s->finish_deferred));
    for (unsigned i = 0; i < s->count; ++i)
        stripeNotifyRetiredLine(s->tunnel, &s->lanes[i]);
    stripeNotifyRetiredLine(s->tunnel, &s->application);
    s->notifications_done = true;
    stripeReleaseInventory(s);
}

static void stripeFinishDeferred(void *userdata)
{
    stripeDrainFinish(userdata);
}

static void stripeAbortGroup(stripe_session_t *s, const char *reason, bool defer_siblings)
{
    assert(! s->closed);
    s->closed = true;
    tunnelCancelFeedback(&s->input_drained);
    if (wloopDeferPending(&s->pump_deferred))
        discard wloopDeferCancel(getWorkerLoop(s->wid), &s->pump_deferred);
    LOGD("ConnectionStripe%s: session closed: %s",
         stripeState(s->tunnel)->role == kStripeClientEndpoint ? "Client" : "Server",
         reason);
    stripeRemoveDeadline(&s->setup_deadline);
    stripeRemoveDeadline(&s->drain_deadline);
    bufferqueueDestroy(&s->tx_queue);
    if (s->tx_active)
    {
        bufferpoolReuseBuffer(s->pool, s->tx_active);
        s->tx_active = NULL;
    }
    bufferbudgetReservationRelease(&s->tx_reservation);
    bufferbudgetAssertEmpty(&s->tx_budget);
    for (unsigned i = 0; i < kStripeFrameWindow; ++i)
    {
        if (s->records[i].body)
            bufferpoolReuseBuffer(s->pool, s->records[i].body);
        s->records[i].body = NULL;
    }
    /* Detach the entire group before calling out. The slots now hold only
     * retained notification targets. A peer can still Finish one first. */
    for (unsigned i = 0; i < s->count; ++i)
        stripeRetireLine(s->tunnel, s->lanes[i]);
    stripeRetireLine(s->tunnel, s->application);
    if (s->application)
    {
        // A complete peer CLOSE already detached the application. An
        // earlier loss cannot certify a complete application stream.
        tunnelFailLine(s->tunnel, s->application);
    }

    if (! defer_siblings)
    {
        stripeDrainFinish(s);
        return;
    }

    /* The original borrowed transport may share its owner with the other
     * lanes. Allow its close to finish before notifying those siblings.
     * Worker Stop still owns the group if the owner loop refuses the wake. */
    if (! s->worker->quiesced)
    {
        discard wloopDefer(getWorkerLoop(s->wid), &s->finish_deferred, stripeFinishDeferred, s);
    }
}

static void stripeAbort(stripe_session_t *s, const char *reason)
{
    stripeAbortGroup(s, reason, false);
}

static void stripeSessionExpired(local_idle_item_t *item)
{
    stripe_session_t *s = item->userdata;
    stripeAbort(s, item == s->drain_deadline ? "drain deadline expired" : "setup deadline expired");
}

static void stripePendingExpired(local_idle_item_t *item)
{
    stripe_line_t *ls   = item->userdata;
    line_t        *line = ls->line;
    tunnel_t      *t    = ls->tunnel;
    LOGD("ConnectionStripeServer: pending JOIN deadline expired");
    stripeRemoveDeadline(&ls->deadline);
    if (lineCanStartWork(line, t))
        tunnelCloseFrom(t, line);
}

static stripe_session_t *stripeSessionCreate(tunnel_t *t, wid_t wid, stripe_id_t id, uint16_t count)
{
    stripe_state_t  *ts = stripeState(t);
    stripe_worker_t *w  = stripeWorker(t, wid);
    if (w->quiesced || w->session_count >= ts->max_sessions || ! stripeTryInitTimers(w, wid))
        return NULL;
    stripe_session_t *s = memoryAllocateZero(sizeof(*s));
    s->tunnel           = t;
    s->worker           = w;
    s->wid              = wid;
    s->pool             = getWorkerBufferPool(wid);
    s->padding          = bufferpoolGetSmallBufferPadding(s->pool);
    s->id               = id;
    s->count            = count;
    bufferbudgetInit(&s->tx_budget, (buffer_budget_cost_t) {ts->max_buffered, ts->max_buffered});
    bufferqueueInitEmpty(&s->tx_queue);
    bufferqueueAttachBudget(&s->tx_queue, &s->tx_budget);
    const bool inserted = stripe_map_t_insert(&w->sessions, id, s).inserted;
    assert(inserted);
    discard inserted;
    s->next = w->head;
    if (w->head)
        w->head->prev = s;
    w->head = s;
    ++w->session_count;
    s->setup_deadline = localidletableCreateItem(
        w->timers, (hash_t) (uintptr_t) &s->setup_deadline, s, stripeSessionExpired, ts->setup_timeout);
    if (! s->setup_deadline)
    {
        stripeAbort(s, "setup deadline registration refused");
        return NULL;
    }
    return s;
}

static sbuf_t *stripeBuffer(stripe_session_t *s, size_t length)
{
    sbuf_t *buf = sbufCreateWithPadding(length, s->padding);
    sbufSetLength(buf, length);
    return buf;
}

/* Match stripeBuffer's exact allocation geometry without checking out storage.
 * Lengths are bounded by validated settings or the DATA frame limit. */
static size_t stripeCanonicalCharge(stripe_session_t *s, size_t length)
{
    size_t     capacity = 0, charge = 0;
    const bool valid =
        sbufTryComputeCapacity(length, s->padding, &capacity) && sbufTryComputeQueueCharge(capacity, &charge);
    assert(valid);
    discard valid;
    return charge;
}

static sbuf_t *stripeCanonicalCopy(stripe_session_t *s, sbuf_t *source)
{
    const size_t length = sbufGetLength(source);
    sbuf_t      *copy   = stripeBuffer(s, length);
    sbufReadRangeToMemory(source, sbufGetMutablePtr(copy), length);
    bufferpoolReuseBuffer(s->pool, source);
    return copy;
}

static void stripeHeader(uint8_t *p, uint8_t type, uint32_t length, uint64_t offset, uint64_t aux)
{
    p[0] = type;
    p[1] = p[2] = p[3] = 0;
    PUT_BE32(p + 4, length);
    PUT_BE64(p + 8, offset);
    PUT_BE64(p + 16, aux);
}

typedef enum
{
    kStripeNoDelivery,
    kStripeDelivered,
    kStripeAborted
} stripe_delivery_t;

static stripe_delivery_t stripeSend(stripe_session_t *s, unsigned index, sbuf_t *buf)
{
    line_t *line = s->lanes[index];
    assert(! s->closed && line);
    const stripe_output_t *output   = stripeState(s->tunnel)->output;
    const bool             upstream = output->owned_line_role == kStripeTransportLine;
    assert(! tunnelPayloadPending(line, upstream));
    // A small DATA record can still occupy an oversized pool allocation.
    if (sbufGetQueueCharge(buf) > 2U * kTunnelPayloadHandoffBytes)
        buf = stripeCanonicalCopy(s, buf);
    discard upstream;
    if (! output->transport_payload(s->tunnel, line, buf))
    {
        stripeAbort(s, "transport handoff refused");
        return kStripeAborted;
    }
    return kStripeDelivered;
}

static stripe_delivery_t stripeClientSendJoin(stripe_session_t *s, stripe_line_t *ls)
{
    assert(ls->client_join_pending && ! ls->paused);
    sbuf_t  *intro = stripeBuffer(s, kStripeJoinSize);
    uint8_t *p     = sbufGetMutablePtr(intro);
    stripeHeader(p, kStripeJoin, kStripeJoinBodySize, 0, 0);
    memoryCopy(p + kStripeHeaderSize, s->id.bytes, sizeof(s->id.bytes));
    PUT_BE16(p + 40, ls->index);
    PUT_BE16(p + 42, s->count);
    PUT_BE32(p + 44, stripeState(s->tunnel)->receive_window);
    /* Count this handoff before the transport can submit Resume or READY. */
    ls->client_join_pending = false;
    ++s->joined;
    return stripeSend(s, ls->index, intro);
}

static bool stripeControl(stripe_session_t *s, uint8_t type, uint64_t offset, uint64_t aux)
{
    /* A Finish on lane zero can enter the pump only after submitting CLOSE and
     * CLOSE_ACK. The final WINDOW precedes CLOSE_ACK. */
    sbuf_t *buf = stripeBuffer(s, kStripeHeaderSize);
    stripeHeader(sbufGetMutablePtr(buf), type, 0, offset, aux);
    return stripeSend(s, 0, buf) == kStripeDelivered;
}

static int stripeWritableLane(stripe_session_t *s)
{
    for (unsigned n = 0; n < s->count; ++n)
    {
        unsigned i = (s->cursor + n) % s->count;
        if (s->lanes[i])
        {
            stripe_line_t *ls = lineGetState(s->lanes[i], s->tunnel);
            if (! ls->paused && ! stripeOutputPending(ls))
                return (int) i;
        }
    }
    return -1;
}

static bool stripeHasCredit(const stripe_session_t *s)
{
    return s->tx_index - s->tx_ack_index < kStripeFrameWindow && s->tx_offset - s->tx_ack_offset < s->peer_window;
}

static bool stripeSourcePressure(stripe_session_t *s, bool can_resume)
{
    assert(! s->closed);
    if (! s->application)
        return false;
    assert(! s->local_close);
    stripe_state_t *ts     = stripeState(s->tunnel);
    const size_t    charge = bufferbudgetGetUsage(&s->tx_budget).charge;
    bool            pause  = ! s->ready || ! stripeHasCredit(s) || stripeWritableLane(s) < 0 ||
                 charge >= (uint64_t) ts->max_buffered * 3 / 4;
    if (s->source_paused && charge > ts->max_buffered / 2)
        pause = true;
    // Bound application input without gating a lane reader. WINDOW,
    // JOIN and gap-filling DATA must still be readable.
    const bool incoming = ts->role == kStripeClientEndpoint;
    if (charge >= (uint64_t) ts->max_buffered * 3 / 4)
        (incoming ? tunnelBlockUpstreamPayload : tunnelBlockDownstreamPayload)(s->tunnel, s->application);
    if (pause == s->source_paused || (! pause && ! can_resume))
        return false;
    if (! pause)
    {
        (incoming ? tunnelUnblockUpstreamPayload : tunnelUnblockDownstreamPayload)(s->tunnel, s->application);
        if (tunnelReceiverPayloadPending(s->tunnel, s->application, incoming))
        {
            // Keep the other direction and all lane readers independent of
            // this input. Even an empty replay owes a final Resume check.
            const bool waiting = tunnelDecide(s->tunnel,
                                              s->application,
                                              incoming,
                                              kTunnelDecisionInputDrained,
                                              false,
                                              &s->input_drained,
                                              stripeMemberReady,
                                              s);
            discard    waiting;
            return false;
        }
    }
    s->source_paused = pause;
    if (! tunnelCanSend(s->tunnel, s->application, ! incoming))
        return false;
    if (pause)
        ts->output->application_pause(s->tunnel, s->application);
    else
        ts->output->application_resume(s->tunnel, s->application);
    return true;
}

static bool stripeStartDrain(stripe_session_t *s, uint64_t submitted_ms)
{
    if (s->worker->quiesced)
        return false;
    wloop_t *loop = getWorkerLoop(s->wid);
    wloopUpdateTime(loop);
    const uint64_t now       = wloopNowMonotonicMS(loop);
    const uint64_t requested = submitted_ms + stripeState(s->tunnel)->drain_timeout;
    // A local Finish can be parked while CLOSE arrives on lane zero.
    // The earlier close bounds this group even if it is observed second.
    if (s->drain_deadline && s->drain_deadline->expire_at_ms <= requested)
        return now < s->drain_deadline->expire_at_ms;
    if (now >= requested)
        return false;
    stripeRemoveDeadline(&s->drain_deadline);
    s->drain_deadline = localidletableCreateItem(
        s->worker->timers, (hash_t) (uintptr_t) &s->drain_deadline, s, stripeSessionExpired, requested - now);
    return s->drain_deadline != NULL;
}

static bool stripeBeginClose(stripe_session_t *s, uint64_t submitted_ms)
{
    assert(! s->closed);
    if (s->local_close)
        return true;
    s->local_close    = true;
    s->receive_paused = false;
    if (stripeStartDrain(s, submitted_ms))
        return true;
    stripeAbort(s, "drain admission closed");
    return false;
}

static stripe_delivery_t stripeDeliver(stripe_session_t *s, line_t *reader)
{
    stripe_record_t *record = &s->records[s->rx_index % kStripeFrameWindow];
    if (! record->body)
        return kStripeNoDelivery;
    if (record->index != s->rx_index || record->offset != s->rx_offset)
    {
        stripeAbort(s, "DATA record index and byte offset disagree");
        return kStripeAborted;
    }
    sbuf_t *buf         = record->body;
    record->body        = NULL;
    const size_t length = sbufGetLength(buf);
    s->rx_offset += length;
    ++s->rx_index;
    if (reader)
    {
        if (! stripeState(s->tunnel)->output->application_payload(s->tunnel, reader, buf))
        {
            stripeAbort(s, "application delivery refused");
            return kStripeAborted;
        }
    }
    else
        bufferpoolReuseBuffer(s->pool, buf);
    return kStripeDelivered;
}

static stripe_delivery_t stripeTransmit(stripe_session_t *s)
{
    if (! stripeHasCredit(s))
        return kStripeNoDelivery;
    int index = stripeWritableLane(s);
    if (index < 0)
        return kStripeNoDelivery;
    if (! s->tx_active)
        s->tx_active = bufferqueuePopFrontReserved(&s->tx_queue, &s->tx_reservation);
    if (! s->tx_active)
        return kStripeNoDelivery;
    size_t length = min(sbufGetLength(s->tx_active), (size_t) kStripeMaxFrame);
    length        = (size_t) min((uint64_t) length, s->peer_window - (s->tx_offset - s->tx_ack_offset));
    assert(length != 0);
    const bool use_pipe = tunnelGetChain(s->tunnel)->supports_splice && sbufIsSplice(s->tx_active) &&
                          length > sbufGetResidentPrefixLength(s->tx_active);
    sbuf_t *out = use_pipe ? bufferpoolGetSpliceBuffer(s->pool) : NULL;
    if (out && sbufGetHeadroom(out) < s->padding)
    {
        bufferpoolReuseBuffer(s->pool, out);
        out = NULL;
    }
    out = sbufMoveRangeTo(s->pool, s->tx_active, out, length, length, s->padding);
    assert(sbufGetHeadroom(out) >= kStripeHeaderSize);
    sbufShiftLeft(out, kStripeHeaderSize);
    stripeHeader(sbufGetMutablePtr(out), kStripeData, (uint32_t) length, s->tx_offset, s->tx_index);
    bufferbudgetReservationSetBytes(&s->tx_reservation, sbufGetLength(s->tx_active));
    if (sbufGetLength(s->tx_active) == 0)
    {
        bufferpoolReuseBuffer(s->pool, s->tx_active);
        s->tx_active = NULL;
        bufferbudgetReservationRelease(&s->tx_reservation);
    }
    s->tx_offset += length;
    s->sent_ends[s->tx_index % kStripeFrameWindow] = s->tx_offset;
    ++s->tx_index;
    s->cursor = (uint16_t) ((index + 1) % s->count);
    return stripeSend(s, (unsigned) index, out);
}

static stripe_delivery_t stripePendingJoin(stripe_session_t *s)
{
    if (s->joined == s->count)
        return kStripeNoDelivery;
    for (unsigned i = 0; i < s->count; ++i)
    {
        if (s->lanes[i] == NULL)
            continue;
        stripe_line_t *ls = lineGetState(s->lanes[i], s->tunnel);
        if (ls->client_join_pending && ! ls->paused && ! stripeOutputPending(ls))
        {
            return stripeClientSendJoin(s, ls);
        }
    }
    return kStripeNoDelivery;
}

static void stripeWake(void *userdata)
{
    stripe_session_t *s = userdata;
    // The registry holds the session through this wake. Only a local
    // protocol abort can reclaim it before a queued reply runs.
    assert(! s->closed);
    // A writable lane can outlive an application whose Finish is parked.
    // After detachment the session drains under its own deadline.
    if (s->application && ! tunnelDispatchAdmitCallback(s->application, s->tunnel))
        return;
    const bool app_upstream = stripeState(s->tunnel)->output->owned_line_role == kStripeApplicationLine;
    for (unsigned remaining = 64; remaining != 0; --remaining)
    {
        if (! s->ready)
        {
            const stripe_delivery_t join = stripePendingJoin(s);
            if (join == kStripeAborted)
                return;
            if (join == kStripeDelivered)
                continue;
        }
        // READY, WINDOW and terminal controls can relieve DATA pressure,
        // but must always follow an outstanding handoff on lane zero.
        const bool control = s->lanes[0] && ! stripeOutputPending(lineGetState(s->lanes[0], s->tunnel));
        if (s->ready)
        {
            // Finish can seal the reader while older uploads still need this
            // application line. Keep READY and receive credit moving for them.
            const bool sealed  = s->application && tunnelOutputSealed(s->tunnel, s->application, app_upstream);
            line_t    *reader  = sealed ? NULL : s->application;
            const bool pending = reader && stripeOutputPending(lineGetState(reader, s->tunnel));
            if (s->ready_pending)
            {
                if (! control || pending)
                    return;
                s->ready_pending = false;
                if (! stripeControl(s, kStripeReady, stripeState(s->tunnel)->receive_window, s->count))
                    return;
                continue;
            }
            const bool              consume  = ! pending && (! reader || ! s->receive_paused);
            const stripe_delivery_t delivery = consume ? stripeDeliver(s, reader) : kStripeNoDelivery;
            if (delivery == kStripeAborted)
                return;
            if (delivery == kStripeDelivered)
                continue;
            const bool credit_due = s->rx_index != s->rx_ack_index;
            if (control && consume && credit_due)
            {
                s->rx_ack_index  = s->rx_index;
                s->rx_ack_offset = s->rx_offset;
                if (! stripeControl(s, kStripeWindow, s->rx_offset, s->rx_index))
                    return;
                continue;
            }
            // A peer CLOSE must not retire a sealed source ahead of its queued Finish.
            if (control && ! sealed && ! pending && ! credit_due && s->remote_close &&
                s->rx_index == s->rx_final_index && ! s->remote_acked)
            {
                if (s->rx_offset != s->rx_final_offset)
                {
                    stripeAbort(s, "CLOSE final byte count disagrees with consumed DATA");
                    return;
                }
                s->remote_acked = true;
                if (! stripeControl(s, kStripeCloseAck, s->rx_final_offset, s->rx_final_index))
                    return;
                if (! stripeBeginClose(s, getHRTimeUs() / 1000U))
                    return;
                line_t *app    = s->application;
                tunnelCancelFeedback(&s->input_drained);
                s->application = NULL;
                if (app)
                {
                    stripe_line_t *ls = lineGetState(app, s->tunnel);
                    ls->retiring      = true;
                    tunnelCloseFrom(s->tunnel, app);
                }
                continue;
            }
            const stripe_delivery_t sent = stripeTransmit(s);
            if (sent == kStripeAborted)
                return;
            if (sent == kStripeDelivered)
                continue;
            if (control && s->local_close && ! s->close_sent && s->tx_offset == s->tx_accepted)
            {
                s->close_sent = true;
                if (! stripeControl(s, kStripeClose, s->tx_offset, s->tx_index))
                    return;
                continue;
            }
            if (control && s->close_acked && s->remote_acked)
            {
                stripeAbort(s, "protocol close completed");
                return;
            }
        }
        // Resume can elicit a final Payload and Finish in the same reply.
        if (! stripeSourcePressure(s, true))
            return;
    }
    stripePump(s);
}

static void stripePump(stripe_session_t *s)
{
    assert(! s->closed);
    if (s->worker->quiesced)
        return;
    // Hold a fast source immediately. Only an independent wake can safely
    // release that hold after draining the protocol's separate queues.
    if (! wloopDeferPending(&s->pump_deferred))
        discard wloopDefer(getWorkerLoop(s->wid), &s->pump_deferred, stripeWake, s);
    discard stripeSourcePressure(s, false);
}

void connectionstripeApplicationPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    stripe_line_t    *ls = lineGetState(line, t);
    stripe_session_t *s  = ls->session;
    if (ls->retiring)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    assert(s && ls->role == kStripeApplicationLine);
    // This attached slot keeps the session in the worker inventory.
    size_t length = sbufGetLength(buf);
    if (length == 0)
    {
        bufferpoolReuseBuffer(s->pool, buf);
        return;
    }
    assert(! s->local_close);
    if (length > stripeState(t)->max_buffered || UINT64_MAX - s->tx_accepted < length)
    {
        bufferpoolReuseBuffer(s->pool, buf);
        stripeAbort(s,
                    length > stripeState(t)->max_buffered ? "application payload exceeds max-buffered-bytes"
                                                          : "application byte counter exhausted");
        return;
    }
    /* Keep suitable pipe input, but never retain a large allocation for a tiny
     * payload. Queue charge is local policy, not kernel pipe memory. */
    const buffer_budget_cost_t used = bufferbudgetGetUsage(&s->tx_budget);
    if (! sbufIsSplice(buf) || sbufGetQueueCharge(buf) > MIN_SIZE(stripeCanonicalCharge(s, length),
                                                                  stripeState(t)->max_buffered - used.charge))
        buf = stripeCanonicalCopy(s, buf);
    if (! bufferqueueTryPushBack(&s->tx_queue, &buf))
    {
        bufferpoolReuseBuffer(s->pool, buf);
        stripeAbort(s, "application queue byte or allocation-charge limit exceeded");
    }
    else
    {
        s->tx_accepted += length;
        stripePump(s);
    }
}

static bool stripeAcceptData(stripe_session_t *s, uint64_t offset, uint64_t index, sbuf_t *body)
{
    const size_t   length = sbufGetLength(body);
    const uint64_t window = stripeState(s->tunnel)->receive_window;
    /* A submitted record advances the ordering cursor. Only WINDOW grants
     * new capacity. All retained ranges are disjoint inside that window. */
    if (index == UINT64_MAX || ! connectionstripeRecordGapFits(s->rx_index, s->rx_offset, index, offset) ||
        index - s->rx_ack_index >= kStripeFrameWindow || UINT64_MAX - offset < length ||
        offset + length - s->rx_ack_offset > window)
        goto reject;
    const uint64_t end_offset = offset + length;
    if (s->remote_close &&
        ! connectionstripeRecordGapFits(index + 1, end_offset, s->rx_final_index, s->rx_final_offset))
        goto reject;
    stripe_record_t *slot = &s->records[index % kStripeFrameWindow];
    if (slot->body)
        goto reject;
    for (unsigned i = 0; i < kStripeFrameWindow; ++i)
    {
        stripe_record_t *other = &s->records[i];
        if (! other->body)
            continue;
        if (other->index < index)
        {
            if (! connectionstripeRecordGapFits(
                    other->index + 1, other->offset + sbufGetLength(other->body), index, offset))
                goto reject;
        }
        else if (! connectionstripeRecordGapFits(index + 1, end_offset, other->index, other->offset))
            goto reject;
    }
    /* Preserve a private pipe or a suitably sized ordinary extraction, with
     * the same window-plus-record storage allowance as exact ordinary copies. */
    if (sbufGetHeadroom(body) < s->padding || sbufGetQueueCharge(body) > stripeCanonicalCharge(s, length))
        body = stripeCanonicalCopy(s, body);
    *slot = (stripe_record_t) {.body = body, .offset = offset, .index = index};
    return true;
reject:
    bufferpoolReuseBuffer(s->pool, body);
    return false;
}

static bool stripeAcceptControl(stripe_session_t *s, uint8_t type, uint64_t offset, uint64_t aux)
{
    stripe_state_t *ts = stripeState(s->tunnel);
    switch (type)
    {
    case kStripeReady:
        if (ts->role != kStripeClientEndpoint || s->ready || s->joined != s->count || aux != s->count ||
            offset < kStripeMinReceiveWindow || offset > kStripeMaxReceiveWindow)
            return false;
        s->peer_window = (uint32_t) offset;
        s->ready       = true;
        stripeRemoveDeadline(&s->setup_deadline);
        return true;
    case kStripeWindow:
        if (! s->ready || aux < s->tx_ack_index || aux > s->tx_index || offset < s->tx_ack_offset ||
            offset > s->tx_offset)
            return false;
        if (aux == s->tx_ack_index)
            return offset == s->tx_ack_offset;
        if (s->sent_ends[(aux - 1) % kStripeFrameWindow] != offset)
            return false;
        s->tx_ack_index  = aux;
        s->tx_ack_offset = offset;
        return true;
    case kStripeClose:
        if (! s->ready || s->remote_close || ! connectionstripeRecordGapFits(s->rx_index, s->rx_offset, aux, offset) ||
            aux - s->rx_ack_index > kStripeFrameWindow || offset - s->rx_ack_offset > ts->receive_window)
            return false;
        for (unsigned i = 0; i < kStripeFrameWindow; ++i)
        {
            const stripe_record_t *record = &s->records[i];
            if (record->body && ! connectionstripeRecordGapFits(
                                    record->index + 1, record->offset + sbufGetLength(record->body), aux, offset))
                return false;
        }
        s->remote_close    = true;
        s->rx_final_offset = offset;
        s->rx_final_index  = aux;
        return stripeStartDrain(s, getHRTimeUs() / 1000U);
    case kStripeCloseAck:
        if (! s->close_sent || s->close_acked || offset != s->tx_offset || aux != s->tx_index)
            return false;
        s->close_acked = true;
        return true;
    default:
        return false;
    }
}

static void stripeServerReady(stripe_session_t *s);

static void stripeReadFrames(tunnel_t *t, line_t *line, sbuf_t *buf, bool completes_join)
{
    stripe_line_t    *ls = lineGetState(line, t);
    stripe_session_t *s  = ls->session;
    assert(s && ls->role == kStripeTransportLine);
    splice_frame_admit_t result = spliceframereaderAdmit(&ls->reader, buf);
    // Only the two transport Payload handlers enter this reader. The final
    // JOIN can start a frame. Application Init queues on a different line.
    assert(result != kSpliceFrameQueued);
    if (completes_join && (result == kSpliceFrameDrain || result == kSpliceFrameEmpty))
        stripeServerReady(s);
    if (result == kSpliceFrameEmpty)
        return;
    if (result != kSpliceFrameDrain)
    {
        stripeAbort(s, "frame parser admission refused");
        return;
    }
    for (;;)
    {
        const uint8_t *p = spliceframereaderPeekHeader(&ls->reader);
        if (! p)
            break;
        uint8_t  type   = p[0];
        uint32_t length = GET_BE32(p + 4);
        uint64_t offset = GET_BE64(p + 8);
        uint64_t aux    = GET_BE64(p + 16);
        bool     data   = type == kStripeData;
        if (p[1] || p[2] || p[3] ||
            (data ? ((! s->ready && stripeState(t)->role != kStripeClientEndpoint) || length == 0 ||
                     length > kStripeMaxFrame)
                  : (length != 0 || ls->index != 0)))
        {
            stripeAbort(s, "invalid frame header, lane or readiness");
            return;
        }
        if (! spliceframereaderBodyReady(&ls->reader, length))
            break;
        bool valid;
        if (data)
        {
            sbuf_t *body = spliceframereaderTakeFrame(&ls->reader, length);
            valid        = stripeAcceptData(s, offset, aux, body);
        }
        else
        {
            spliceframereaderDiscardFrame(&ls->reader, 0);
            valid = stripeAcceptControl(s, type, offset, aux);
        }
        if (! valid)
        {
            stripeAbort(s, data ? "invalid DATA range or receive window" : "invalid control frame or session state");
            return;
        }
        stripePump(s);
    }
    if (! spliceframereaderEndDrain(&ls->reader))
        stripeAbort(s, "frame parser retained allocation-charge limit exceeded");
}

static void stripeLineInit(tunnel_t *t, line_t *line, stripe_session_t *s, stripe_line_role_t role, unsigned index)
{
    stripe_line_t *ls = lineGetState(line, t);
    *ls = (stripe_line_t) {.session = s, .line = line, .tunnel = t, .role = role, .index = (uint16_t) index};
    if (s != NULL)
        ++s->attached;
    if (role == kStripeTransportLine)
        spliceframereaderInit(&ls->reader,
                              lineGetBufferPool(line),
                              kStripeHeaderSize,
                              stripeState(t)->max_buffered,
                              stripeState(t)->max_buffered,
                              tunnelGetChain(t)->supports_splice);
}

static void stripeServerReady(stripe_session_t *s)
{
    tunnel_t *t     = s->tunnel;
    // The completing JOIN can already include DATA. READY on the wire
    // waits for the scheduled backend Init and its pressure feedback.
    s->ready         = true;
    s->ready_pending = true;
    stripeRemoveDeadline(&s->setup_deadline);
    line_t *app = lineCreateForTunnel(t, s->wid);
    stripeLineInit(t, app, s, kStripeApplicationLine, 0);
    s->application = app;
    lineCopyIngressContext(app, s->lanes[0]);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(app), IP_PROTO_TCP);
    stripeState(t)->output->init_owned(t, app);
    stripePump(s);
}

/* A server inlet remains unassociated until its full bounded JOIN is known.
 * Worker routing uses immutable configuration and ID bytes, never foreign line
 * state. The replay through PipeTunnel initializes a fresh target line. */
static void stripeServerJoin(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    stripe_line_t  *ls        = lineGetState(line, t);
    stripe_state_t *ts        = stripeState(t);
    const char     *rejection = "invalid JOIN header, member index, count or receive window";
    /* Existing owners may flush synchronously during drain. They must not
     * complete a pending group or create another application after quiescence. */
    if (stripeWorker(t, lineGetWID(line))->quiesced)
    {
        rejection = "JOIN admission closed";
        goto reject;
    }
    const size_t take = min(sbufGetLength(buf), (size_t) (kStripeJoinSize - ls->intro_have));
    sbufReadRangeToMemory(buf, ls->intro + ls->intro_have, take);
    ls->intro_have += (uint16_t) take;
    if (ls->intro_have != kStripeJoinSize)
    {
        lineReuseBuffer(line, buf);
        return;
    }
    const uint8_t *p      = ls->intro;
    uint16_t       index  = GET_BE16(p + 40);
    uint16_t       count  = GET_BE16(p + 42);
    uint32_t       window = GET_BE32(p + 44);
    if (p[0] != kStripeJoin || p[1] || p[2] || p[3] || GET_BE32(p + 4) != kStripeJoinBodySize || GET_BE64(p + 8) ||
        GET_BE64(p + 16) || ! count || count > ts->connections || index >= count || window < kStripeMinReceiveWindow ||
        window > kStripeMaxReceiveWindow)
        goto reject;
    stripe_id_t id;
    memoryCopy(id.bytes, p + kStripeHeaderSize, sizeof(id.bytes));
    id.hash      = calcHashBytesSeed(id.bytes, sizeof(id.bytes), ts->hash_seed);
    wid_t target = (wid_t) (id.hash % ts->worker_count);
    if (target != lineGetWID(line))
    {
        if (sbufGetLength(buf) > ts->max_buffered)
        {
            rejection = "JOIN replay exceeds max-buffered-bytes";
            goto reject;
        }
        buffer_pool_t *pool   = lineGetBufferPool(line);
        size_t         length = kStripeJoinSize + sbufGetLength(buf);
        sbuf_t        *replay = sbufCreateWithPadding(length, bufferpoolGetSmallBufferPadding(pool));
        sbufSetLength(replay, length);
        memoryCopy(sbufGetMutablePtr(replay), ls->intro, kStripeJoinSize);
        sbufReadRangeToMemory(buf, sbufGetMutablePtr(replay) + kStripeJoinSize, sbufGetLength(buf));
        bufferpoolReuseBuffer(pool, buf);
        if (pipeTo(t, line, target))
        {
            stripeUnlinkPending(ls);
            // The local parser remains attached until the wrapper retires
            // this original transport. Only the companion processes JOIN.
            ls->retiring = true;
            discard pipeReplayUpstreamPayload(t, line, replay);
        }
        else
        {
            bufferpoolReuseBuffer(pool, replay);
            tunnelCloseFrom(t, line);
        }
        return;
    }
    stripe_worker_t  *w     = stripeWorker(t, target);
    stripe_map_t_iter found = stripe_map_t_find(&w->sessions, id);
    stripe_session_t *s     = found.ref ? found.ref->second : NULL;
    if (s && (s->closed || s->count != count || s->peer_window != window || s->lanes[index] || s->ready ||
              s->local_close))
    {
        rejection = "duplicate or inconsistent JOIN for an existing group";
        goto reject;
    }
    if (! s)
    {
        s = stripeSessionCreate(t, target, id, count);
        if (! s)
        {
            rejection = "session admission closed or max-sessions reached";
            goto reject;
        }
        s->peer_window = window;
    }
    stripeUnlinkPending(ls);
    ++s->attached;
    ls->session     = s;
    ls->index       = index;
    s->lanes[index] = line;
    ++s->joined;
    stripeReadFrames(t, line, buf, s->joined == s->count);
    return;
reject:
    LOGD("ConnectionStripeServer: transport rejected: %s", rejection);
    lineReuseBuffer(line, buf);
    tunnelCloseFrom(t, line);
}

void connectionstripeTransportPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    stripe_line_t *ls = lineGetState(line, t);
    assert(ls->role == kStripeTransportLine);
    if (ls->retiring)
        lineReuseBuffer(line, buf);
    else if (! ls->session)
        stripeServerJoin(t, line, buf);
    else
        stripeReadFrames(t, line, buf, false);
}

void connectionstripeClientInit(tunnel_t *t, line_t *app)
{
    stripe_state_t *ts = stripeState(t);
    assert(ts->role == kStripeClientEndpoint);
    address_context_t *destination = lineGetDestinationAddressContext(app);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, app);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    wid_t wid = lineGetWID(app);
    if (stripeWorker(t, wid)->quiesced)
    {
        tunnelCloseFrom(t, app);
        return;
    }
    stripe_id_t id;
    do
    {
        getRandomBytes(id.bytes, sizeof(id.bytes));
        id.hash = calcHashBytesSeed(id.bytes, sizeof(id.bytes), ts->hash_seed);
    } while (stripe_map_t_contains(&stripeWorker(t, wid)->sessions, id));
    stripe_session_t *s = stripeSessionCreate(t, wid, id, ts->connections);
    if (! s)
    {
        tunnelCloseFrom(t, app);
        return;
    }
    s->application = app;
    stripeLineInit(t, app, s, kStripeApplicationLine, 0);
    for (unsigned i = 0; i < s->count; ++i)
    {
        line_t *lane = lineCreateForTunnel(t, wid);
        stripeLineInit(t, lane, s, kStripeTransportLine, i);
        stripe_line_t *ls       = lineGetState(lane, t);
        ls->client_join_pending = true;
        addresscontextSetOnlyProtocol(lineGetSourceAddressContext(lane), IP_PROTO_TCP);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(lane), IP_PROTO_TCP);
        s->lanes[i] = lane;
    }
    for (unsigned i = 0; i < s->count; ++i)
        ts->output->init_owned(t, s->lanes[i]);
    stripePump(s);
}

void connectionstripeServerInit(tunnel_t *t, line_t *line)
{
    stripe_state_t *ts = stripeState(t);
    assert(ts->role == kStripeServerEndpoint);
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, line);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    wid_t            wid = lineGetWID(line);
    stripe_worker_t *w   = stripeWorker(t, wid);
    stripeLineInit(t, line, NULL, kStripeTransportLine, 0);
    if (w->quiesced || w->pending_count >= ts->max_pending || ! stripeTryInitTimers(w, wid))
    {
        tunnelCloseFrom(t, line);
        return;
    }
    stripe_line_t *ls = lineGetState(line, t);
    ls->pending       = true;
    ls->pending_next  = w->pending;
    if (w->pending)
        w->pending->pending_prev = ls;
    w->pending = ls;
    ++w->pending_count;
    ls->deadline =
        localidletableCreateItem(w->timers, (hash_t) (uintptr_t) ls, ls, stripePendingExpired, ts->setup_timeout);
    if (! ls->deadline)
    {
        tunnelCloseFrom(t, line);
        return;
    }
    ts->output->est_borrowed(t, line);
}

static void stripeFinish(tunnel_t *t, line_t *line, stripe_line_role_t role)
{
    stripe_line_t    *ls = lineGetState(line, t);
    stripe_session_t *s  = ls->session;
    assert(ls->role == role);
    if (! s || ls->retiring)
        return;
    assert(! s->closed);
    ls->retiring = true;
    tunnelCancelFeedback(&ls->handoff);
    if (role == kStripeApplicationLine)
    {
        assert(s->application == line);
        tunnelCancelFeedback(&s->input_drained);
        s->application = NULL;
        if (! s->ready && s->tx_accepted == 0)
            stripeAbort(s, "application finished before group readiness");
        else if (stripeBeginClose(s, tunnelFinishTimeMS(t, line)))
            stripePump(s);
        return;
    }

    assert(s->lanes[ls->index] == line);
    s->lanes[ls->index] = NULL;
    const bool expected = s->remote_acked && s->close_sent;
    if (expected && s->lanes[0])
        stripePump(s);
    else
        stripeAbortGroup(s,
                         expected ? "control transport closed" : "transport lost before protocol close",
                         stripeState(t)->output->owned_line_role != kStripeTransportLine);
}

void connectionstripeApplicationFinish(tunnel_t *t, line_t *line)
{
    stripeFinish(t, line, kStripeApplicationLine);
}

void connectionstripeTransportFinish(tunnel_t *t, line_t *line)
{
    stripeFinish(t, line, kStripeTransportLine);
}

static void stripePressure(tunnel_t *t, line_t *line, stripe_line_role_t role, bool paused)
{
    stripe_line_t    *ls = lineGetState(line, t);
    stripe_session_t *s  = ls->session;
    assert(ls->role == role);
    if (ls->retiring)
        return;
    ls->paused = paused;
    if (! s)
        return;
    if (role == kStripeApplicationLine)
        s->receive_paused = paused;
    stripePump(s);
}

void connectionstripeSetApplicationPaused(tunnel_t *t, line_t *line, bool paused)
{
    stripePressure(t, line, kStripeApplicationLine, paused);
}
void connectionstripeSetTransportPaused(tunnel_t *t, line_t *line, bool paused)
{
    stripePressure(t, line, kStripeTransportLine, paused);
}
void connectionstripeClientTransportEstablished(tunnel_t *t, line_t *line)
{
    stripe_line_t *ls = lineGetState(line, t);
    assert(stripeState(t)->role == kStripeClientEndpoint && ls->role == kStripeTransportLine);
    if (ls->retiring)
        return;
    assert(ls->session);
    stripe_session_t *s = ls->session;
    if (! s->established && s->application != NULL)
    {
        s->established = true;
        stripeState(t)->output->est_borrowed(t, s->application);
    }
}

static void stripeWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard          context;
    stripe_worker_t *w = stripeWorker(t, wid);
    w->quiesced        = true;
    if (w->timers)
        localidletableQuiesce(w->timers);
    for (stripe_session_t *s = w->head; s; s = s->next)
    {
        tunnelCancelFeedback(&s->input_drained);
        if (! s->closed)
        {
            if (s->application)
            {
                stripe_line_t *app = lineGetState(s->application, t);
                tunnelCancelFeedback(&app->handoff);
            }
            for (unsigned i = 0; i < s->count; ++i)
            {
                if (s->lanes[i])
                {
                    stripe_line_t *lane = lineGetState(s->lanes[i], t);
                    tunnelCancelFeedback(&lane->handoff);
                }
            }
        }
        if (wloopDeferPending(&s->pump_deferred))
            discard wloopDeferCancel(getWorkerLoop(wid), &s->pump_deferred);
        if (wloopDeferPending(&s->finish_deferred))
            discard wloopDeferCancel(getWorkerLoop(wid), &s->finish_deferred);
    }
}

static void stripeWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    stripeWorkerQuiesce(t, wid, context);
    stripe_worker_t *w = stripeWorker(t, wid);
    while (w->head)
    {
        if (w->head->closed)
            stripeDrainFinish(w->head);
        else
            stripeAbort(w->head, "worker stopped");
    }
    while (w->pending)
    {
        line_t *line = w->pending->line;
        tunnelCloseFrom(t, line);
    }
    if (w->timers)
    {
        assert(localidletableGetItemCount(w->timers) == 0);
        localidletableDestroy(w->timers);
        w->timers = NULL;
    }
}

static void stripeDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard         context;
    stripe_state_t *ts = stripeState(t);
    for (unsigned i = 0; ts->workers && i < ts->worker_count; ++i)
    {
        stripe_worker_t *w = &ts->workers[i];
        assert(! w->head && ! w->pending && ! w->timers);
        stripe_map_t_drop(&w->sessions);
    }
    memoryFree(ts->workers);
    tunnelDestroy(t);
}

static bool stripeSetting(const cJSON *settings, const char *key, uint32_t def, uint32_t low, uint32_t high,
                          uint32_t *out)
{
    int64_t             value  = def;
    json_value_status_t status = jsonGetObjectIntegerInRange(settings, key, low, high, &value);
    if (status == kJsonValueInvalid)
    {
        LOGF("ConnectionStripe: setting '%s' must be an integer from %u to %u", key, (unsigned) low, (unsigned) high);
        return false;
    }
    *out = (uint32_t) value;
    return true;
}

static bool stripeSettings(tunnel_t *t, node_t *node)
{
    const bool   client   = stripeState(t)->role == kStripeClientEndpoint;
    const cJSON *settings = node->node_settings_json;
    if (settings && ! cJSON_IsObject(settings))
    {
        LOGF("ConnectionStripe: 'settings' must be an object");
        return false;
    }
    if (! node->next || ! node->next[0] || ! jsonObjectFieldStringsAreExact(node->node_json, "next"))
    {
        LOGF("ConnectionStripe: 'next' must name a nonempty next node without embedded NUL bytes");
        return false;
    }
    const cJSON *field;
    cJSON_ArrayForEach(field, settings)
    {
        const char *key = field->string;
        if (! key || (field->type & cJSON_NameHasEmbeddedNul) != 0)
        {
            LOGF("ConnectionStripe: every setting must have a name without embedded NUL bytes");
            return false;
        }
        bool known = stringCompare(key, client ? "connections" : "max-connections") == 0 ||
                     stringCompare(key, "receive-window-bytes") == 0 || stringCompare(key, "max-buffered-bytes") == 0 ||
                     stringCompare(key, "setup-timeout-ms") == 0 || stringCompare(key, "drain-timeout-ms") == 0 ||
                     stringCompare(key, "max-sessions") == 0 ||
                     (! client && stringCompare(key, "max-pending-connections") == 0);
        if (! known)
        {
            LOGF("ConnectionStripe%s: unknown setting '%s'", client ? "Client" : "Server", key);
            return false;
        }
        for (const cJSON *other = field->next; other; other = other->next)
            if (stringCompare(key, other->string) == 0)
            {
                LOGF("ConnectionStripe: duplicate setting '%s'", key);
                return false;
            }
    }
    stripe_state_t *ts = stripeState(t);
    uint32_t        count;
    if (client && ! cJSON_GetObjectItemCaseSensitive(settings, "connections"))
    {
        LOGF("ConnectionStripeClient: setting 'connections' is required (integer from 1 to %u)",
             (unsigned) kStripeMaxConnections);
        return false;
    }
    if (! stripeSetting(settings,
                        client ? "connections" : "max-connections",
                        kStripeMaxConnections,
                        1,
                        kStripeMaxConnections,
                        &count) ||
        ! stripeSetting(settings,
                        "receive-window-bytes",
                        1024 * 1024,
                        kStripeMinReceiveWindow,
                        kStripeMaxReceiveWindow,
                        &ts->receive_window) ||
        ! stripeSetting(settings, "max-buffered-bytes", 4 * 1024 * 1024, 65536, 64 * 1024 * 1024, &ts->max_buffered) ||
        ! stripeSetting(settings, "setup-timeout-ms", 10000, 1, 600000, &ts->setup_timeout) ||
        ! stripeSetting(settings, "drain-timeout-ms", 10000, 1, 600000, &ts->drain_timeout) ||
        ! stripeSetting(settings, "max-sessions", 1024, 1, 65536, &ts->max_sessions) ||
        ! stripeSetting(settings, "max-pending-connections", 1024, 1, 65536, &ts->max_pending))
        return false;
    ts->connections = (uint16_t) count;
    return true;
}

tunnel_t *connectionstripeCreate(node_t *node, stripe_endpoint_role_t role, const stripe_output_t *output)
{
    assert(node);
    assert(role == kStripeClientEndpoint || role == kStripeServerEndpoint);
    assert(output && output->init_owned && output->est_borrowed && output->transport_payload &&
           output->application_payload && output->application_pause && output->application_resume);
    tunnel_t *t = tunnelCreate(node, sizeof(stripe_state_t), sizeof(stripe_line_t));
    if (! t)
        return NULL;
    t->onLineCleanup   = stripeLineClear;
    t->onDestroy       = stripeDestroy;
    stripe_state_t *ts = stripeState(t);
    ts->role           = role;
    ts->output         = output;
    if (! stripeSettings(t, node))
    {
        stripeDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    ts->hash_seed    = fastRand64();
    ts->worker_count = getWorkersCount();
    ts->workers      = memoryAllocateZero((size_t) ts->worker_count * sizeof(*ts->workers));
    for (unsigned i = 0; i < ts->worker_count; ++i)
        ts->workers[i].sessions = stripe_map_t_init();
    t->onWorkerQuiesce = stripeWorkerQuiesce;
    t->onWorkerStop    = stripeWorkerStop;
    return t;
}
