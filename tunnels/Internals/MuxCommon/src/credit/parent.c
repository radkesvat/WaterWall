#include "MuxCommon/mux_settings.h"
#include "internal.h"
#include "tunnel_dispatch.h"

enum
{
    kHandshakeMs  = 10000,
    kCloseMs      = 30000,
    kGraceMs      = 10000,
    kReleaseBytes = 256 * 1024,
    kQuantum      = 64 * 1024,
    kChildStage   = 8 * 1024 * 1024,
    kParentStage  = 64 * 1024 * 1024,
    kPumpBytes    = 2 * kTunnelPayloadHandoffBytes,
    kPumpSteps    = 256
};

static uint32_t minimumWriteLimit(uint16_t padding)
{
    // Reserve room to retain a maximum source frame even during encoding.
    return 2U * kMuxMaxDataFrameLength + 3U * padding + 2048U;
}

bool muxCreditValidateConfig(uint32_t slots, uint32_t child_limit, uint32_t parent_limit, uint32_t write_limit,
                             uint16_t padding)
{
    mux_credit_params_t offer;
    const uint32_t      write_min = minimumWriteLimit(padding);
    if (write_limit >= write_min && muxCreditGeometry(slots, child_limit, parent_limit, padding, &offer))
        return true;
    uint64_t child_min = 0, parent_min = 0;
    discard  muxCreditMinimums(slots, padding, &child_min, &parent_min);
    LOGF("Credit Mux: infeasible limits for %u slots, padding %u. Need child-buffer-limit >= %llu, "
         "parent-buffer-limit >= %llu and parent-write-buffer-limit >= %u",
         slots,
         (unsigned) padding,
         (unsigned long long) child_min,
         (unsigned long long) parent_min,
         write_min);
    return false;
}

/* All chains have contributed to worker headroom before onPrepare. */
void muxCreditPrepareConfig(uint32_t slots, uint32_t child_limit, uint32_t parent_limit, uint32_t write_limit)
{
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        const uint16_t padding = bufferpoolGetLargeBufferPadding(getWorkerBufferPool(wid));
        if (! muxCreditValidateConfig(slots, child_limit, parent_limit, write_limit, padding))
        {
            startupFailureRecord(1);
            return;
        }
    }
}

static bool linked(mux_credit_parent_t *p, mux_session_t *s, mux_list_id_t id)
{
    return s->links[id].prev != NULL || p->lists[id].head == s;
}

static void enqueue(mux_credit_parent_t *p, mux_session_t *s, mux_list_id_t id)
{
    if (linked(p, s, id))
        return;
    mux_list_t *list  = &p->lists[id];
    s->links[id].prev = list->tail;
    if (list->tail)
        list->tail->links[id].next = s;
    else
        list->head = s;
    list->tail = s;
    if (id == kFeedback)
        muxPressureFeedback(p->config.pressure, true);
}

static void unlinkSession(mux_credit_parent_t *p, mux_session_t *s, mux_list_id_t id)
{
    if (! linked(p, s, id))
        return;
    mux_list_t *list = &p->lists[id];
    mux_link_t *link = &s->links[id];
    if (link->prev)
        link->prev->links[id].next = link->next;
    else
        list->head = link->next;
    if (link->next)
        link->next->links[id].prev = link->prev;
    else
        list->tail = link->prev;
    *link = (mux_link_t) {0};
    if (id == kFeedback)
        muxPressureFeedback(p->config.pressure, false);
    if (id == kDirty && ! list->head)
        p->release_at = 0;
    if (id == kExpired)
        p->grace_at = list->head ? list->head->close_at : 0;
}

static mux_session_t *lookup(mux_credit_parent_t *p, mux_cid_t cid)
{
    mux_session_map_t_iter it = mux_session_map_t_find(&p->sessions, cid);
    return it.ref ? it.ref->second : NULL;
}

static mux_session_t *newSession(mux_credit_parent_t *p, mux_cid_t cid)
{
    mux_session_t *s = memoryAllocateZero(sizeof(*s));
    s->cid           = cid;
    s->opened        = ! p->client;
    s->window.size   = p->initial_window;
    bufferqueueInitEmpty(&s->staged);
    bufferqueueAttachBudget(&s->staged, &p->staging);
    if (UNLIKELY(! mux_session_map_t_insert(&p->sessions, cid, s).inserted))
    {
        LOGF("Credit Mux: duplicate session insertion");
        abortProgramNow(1);
    }
    return s;
}

static size_t stagedBytes(const mux_session_t *s)
{
    return s->head_cost.cost.bytes + bufferqueueGetLength(&s->staged);
}

static size_t stagedCharge(const mux_session_t *s)
{
    return s->head_cost.cost.charge + bufferqueueGetCharge(&s->staged);
}

static void discardStaged(mux_credit_parent_t *p, mux_session_t *s)
{
    if (s->head)
    {
        bufferbudgetReservationRelease(&s->head_cost);
        bufferpoolReuseBuffer(p->pool, s->head);
        s->head = NULL;
    }
    bufferqueueDestroy(&s->staged);
}

static void removeSession(mux_credit_parent_t *p, mux_session_t *s)
{
    assert(! s->child && s->tx.committed == s->tx.released && s->rx.committed == s->rx.released);
    for (unsigned i = 0; i < kListCount; ++i)
        unlinkSession(p, s, (mux_list_id_t) i);
    muxPressureBlocked(p->config.pressure, &s->pressure, false);
    mux_session_map_t_erase(&p->sessions, s->cid);
    discardStaged(p, s);
    memoryFree(s);
    p->check_idle = muxCreditCount(p) == 0;
}

mux_credit_parent_t *muxCreditCreate(tunnel_t *t, line_t *parent, const mux_credit_config_t *config)
{
    mux_credit_parent_t *p = memoryAllocateZero(sizeof(*p));
    p->config              = *config;
    p->t                   = t;
    p->parent              = parent;
    p->pool                = lineGetBufferPool(parent);
    p->loop                = getWorkerLoop(lineGetWID(parent));
    p->client              = config->orientation == kMuxChildrenTowardPrev;
    p->padding             = bufferpoolGetLargeBufferPadding(p->pool);
    p->sessions            = mux_session_map_t_init();
    if (UNLIKELY(! muxCreditGeometry(config->slots, config->child_limit, config->parent_limit, p->padding, &p->local) ||
                 config->write_limit < minimumWriteLimit(p->padding)))
    {
        LOGF("Credit Mux: prepared buffer geometry changed before parent Init");
        abortProgramNow(1);
    }
    // One encoded frame, a control and their allocation overhead remain
    // available even if all staging belongs to credit-starved children.
    const size_t reserve  = kMuxMaxDataFrameLength + 2U * p->padding + 1024;
    const size_t capacity = MIN_SIZE(kParentStage, config->write_limit - reserve);
    bufferbudgetInit(&p->staging, (buffer_budget_cost_t) {.bytes = capacity, .charge = capacity});
    p->next = config->worker->parents;
    if (p->next)
        p->next->prev = p;
    config->worker->parents = p;
    return p;
}

static void discardSessions(mux_credit_parent_t *p)
{
    c_foreach(it, mux_session_map_t, p->sessions)
    {
        mux_session_t *s = it.ref->second;
        discardStaged(p, s);
        memoryFree(s);
    }
    bufferbudgetAssertEmpty(&p->staging);
    mux_session_map_t_drop(&p->sessions);
}

void muxCreditDrainSessions(mux_credit_worker_t *worker)
{
    assert(! worker->timer && ! worker->due_head && ! worker->due_tail);
    for (mux_credit_parent_t *p = worker->parents; p; p = p->next)
    {
        assert(! p->running && ! p->client);
        discardSessions(p);
        p->sessions = mux_session_map_t_init();
        memoryZero(p->lists, sizeof(p->lists));
        p->tx.shared_used = p->rx.shared_used = 0;
        p->handshake_at = p->grace_at = p->release_at = 0;
    }
}

static void freeParent(mux_credit_parent_t *p)
{
    discardSessions(p);
    if (p->config.memory_budget)
        muxMemoryRelease(p->config.memory_budget, p->config.write_limit);
    memoryFree(p);
}

void muxCreditDestroy(mux_credit_parent_t *p)
{
    muxCreditUnlink(p);
    p->destroyed = true;
    // The active pump holds only this independent record and the allocation
    // reference on the carrier. Its wrapper and all line slots can be gone.
    if (! p->running)
        freeParent(p);
}

bool muxCreditReady(const mux_credit_parent_t *p)
{
    return p->sent && p->received;
}

uint32_t muxCreditCount(const mux_credit_parent_t *p)
{
    return (uint32_t) mux_session_map_t_size(&p->sessions);
}

size_t muxCreditClosingCount(const mux_credit_parent_t *p)
{
    // A rejected Open can also wait for DONE without ever having a child.
    size_t count = 0;
    c_foreach(it, mux_session_map_t, p->sessions)
    {
        const mux_session_t *s = it.ref->second;
        if (s->closing && s->attached_once)
            ++count;
    }
    return count;
}

bool muxCreditCanAttach(const mux_credit_parent_t *p)
{
    const uint32_t slots = p->received ? p->tx.limits.slots : p->local.slots;
    return ! p->grace_at && muxCreditCount(p) < slots;
}

void muxCreditAttach(mux_credit_parent_t *p, mux_cid_t cid, line_t *child, mux_child_flow_t *flow,
                     buffer_queue_t *queue)
{
    assert(cid && (! p->client || muxCreditCanAttach(p)));
    mux_session_t *s = p->client ? newSession(p, cid) : lookup(p, cid);
    assert(s && ! s->attached_once && queue->budget);
    s->child         = child;
    s->attached_once = true;
    s->flow          = flow;
    s->queue         = queue;
    p->inbound       = queue->budget;
    if (! muxCreditReady(p))
    {
        enqueue(p, s, kStartup);
        // UdpListener creates the association while dispatching its first
        // datagram. A hold still active after Init drops it. Let its
        // framed callback enter bounded staging before applying the hold.
        // This is an ingress observation only. Mux always carries a stream.
        flow->wire_paused =
            addresscontextClassifyTransport(lineGetSourceAddressContext(child)) != kAddressContextTransportUdp;
    }
}

static void cancelStaged(mux_credit_parent_t *p, mux_session_t *s)
{
    muxPressureBlocked(p->config.pressure, &s->pressure, false);
    const size_t bytes = stagedBytes(s);
    if (bytes)
    {
        LOGD("Credit Mux: canceled uncommitted DATA cid=%u bytes=%zu", s->cid, bytes);
        discardStaged(p, s);
        muxPressureStage(p->config.pressure, &p->staging, bytes);
    }
    unlinkSession(p, s, kShared);
    unlinkSession(p, s, kOpening);
    unlinkSession(p, s, kTransport);
}

static void beginClose(mux_credit_parent_t *p, mux_session_t *s, bool reset)
{
    if (! s->closing)
    {
        s->closing  = true;
        s->close_at = muxNow(p) + kCloseMs;
        enqueue(p, s, kClosing);
    }
    if (reset && ! s->terminal_sent)
        s->reset = true;
    if (reset || s->peer_terminal)
        cancelStaged(p, s);
    enqueue(p, s, kReady);
}

void muxCreditDetach(mux_credit_parent_t *p, mux_cid_t cid, bool reset)
{
    mux_session_t *s = lookup(p, cid);
    assert(s && s->child);
    tunnelCancelNotify(p->t, s->child, ! p->client, kNotifyDelivery | kNotifyPressure | kNotifyReaderGone);
    s->child  = NULL;
    s->flow   = NULL;
    s->queue  = NULL;
    s->paused = false;
    // A child's slot cannot advance the carrier cursor. Retire a held first
    // prefix on that line before reporting it as released. More carrier input
    // can consume the same prefix before this turn runs.
    if (p->observed && p->frame.cid == cid && ! p->finishing &&
        ! tunnelRequestTurn(p->t, p->parent, ! p->client, false))
        tunnelFailLine(p->t, p->parent);
    // The wrapper now disposes its retained queue. If a delivery is in
    // flight, its callback owns the gap in the contiguous retired prefix.
    if (! s->pending_delivery)
        s->retired = s->arrived;
    beginClose(p, s, reset && ! s->peer_terminal && s->tx.committed != UINT64_MAX);
}

static void failParent(mux_credit_parent_t *p, mux_cid_t cid, const char *reason)
{
    LOGW("Credit Mux: closing parent cid=%u reason=%s role=%s node=%s",
         cid,
         reason,
         p->client ? "MuxClient" : "MuxServer",
         muxNodeLabel(tunnelGetNode(p->t)));
    if (p->finishing)
        p->input_failed = true;
    else
        p->config.loss(p->t, p->parent);
}

static bool carrierWritable(const mux_credit_parent_t *p)
{
    return tunnelCanSend(p->t, p->parent, p->client) && ! tunnelConsumerPaused(p->t, p->parent, p->client) &&
           ! tunnelPayloadPending(p->parent, p->client);
}

static void sendWire(mux_credit_parent_t *p, sbuf_t *buf)
{
    assert(p->running && ! tunnelConsumerPaused(p->t, p->parent, p->client) &&
           ! tunnelPayloadPending(p->parent, p->client));
    p->turn_bytes += sbufGetLength(buf);
    muxHandoff(p->t, p->parent, p->client, buf);
}

static void sendPreface(mux_credit_parent_t *p)
{
    sbuf_t *buf = sbufCreateWithPadding(kMuxCreditPrefaceLength, p->padding);
    sbufSetLength(buf, kMuxCreditPrefaceLength);
    muxEncodeCreditPreface(sbufGetMutablePtr(buf), &p->local);
    p->sent = true;
    if (p->received)
        p->handshake_at = 0;
    sendWire(p, buf);
}

static void readPreface(mux_credit_parent_t *p, stream_input_t *stream)
{
    mux_credit_params_t peer;
    const size_t        count = MIN_SIZE(streamAvailable(stream), kMuxCreditPrefaceLength);
    const uint8_t      *bytes = count >= kMuxFrameLength ? streamPeek(stream, count) : NULL;
    if (count >= kMuxFrameLength && ! bytes)
        return;
    const mux_peek_result_t result = muxInspectCreditPreface(bytes, count, &peer);
    if (result == kMuxPeekNeedMore)
    {
        p->input_ready = false;
        return;
    }
    if (result != kMuxPeekReady || (p->client && ! p->sent))
    {
        failParent(p, 0, "expected Credit Mux preface. Check that both endpoints select flow-control=credit");
        return;
    }
    streamConsume(stream, kMuxCreditPrefaceLength);
    const uint32_t slots = min(p->local.slots, peer.slots);
    if (! muxCreditInit(&p->tx, &peer, slots) || ! muxCreditInit(&p->rx, &p->local, slots))
    {
        failParent(p, 0, "invalid credit offer");
        return;
    }
    p->initial_window = p->config.adaptive_window ? muxWindowInitial(&peer) : peer.child;
    p->received       = true;
    if (p->sent)
        p->handshake_at = 0;
    LOGI("Credit Mux: negotiated slots=%u tx-floor=%u tx-child=%u tx-parent=%u rx-floor=%u rx-child=%u rx-parent=%u "
         "initial-window=%u adaptive-window=%s role=%s node=%s",
         slots,
         peer.floor,
         peer.child,
         peer.parent,
         p->local.floor,
         p->local.child,
         p->local.parent,
         p->initial_window,
         p->config.adaptive_window ? "yes" : "no",
         p->client ? "MuxClient" : "MuxServer",
         muxNodeLabel(tunnelGetNode(p->t)));
}

static void progress(mux_credit_parent_t *p, mux_session_t *s, bool flush)
{
    assert(s->rx.released <= s->retired && s->retired <= s->arrived && s->arrived <= s->rx.committed);
    if (s->paused || s->done_sent || s->retired == s->rx.released)
        return;
    if (flush || s->retired - s->rx.released >= kReleaseBytes)
    {
        unlinkSession(p, s, kDirty);
        s->report_due = true;
        enqueue(p, s, kFeedback);
    }
    else if (! s->report_due)
    {
        enqueue(p, s, kDirty);
        if (! p->release_at)
            p->release_at = muxNow(p) + 1;
    }
}

static sbuf_t *controlBuffer(mux_credit_parent_t *p, mux_cid_t cid, uint8_t flag, uint64_t value)
{
    const uint32_t length = flag == kMuxFlagRelease ? kMuxReleaseLength : 0;
    sbuf_t        *buf    = sbufCreateWithPadding(kMuxFrameLength + length, p->padding);
    sbufSetLength(buf, kMuxFrameLength + length);
    mux_wire_header_t header;
    muxSetMuxFrameHeader(&header, length, cid, flag);
    sbufWrite(buf, &header, kMuxFrameLength);
    if (length)
        muxEncodeRelease(sbufGetMutablePtr(buf) + kMuxFrameLength, value);
    return buf;
}

/* A carrier turn can run before a scheduled pressure decision. Sample
 * before acting, and wait from that same level so a subsequent release
 * cannot be lost when a handoff pauses and resumes within one turn. */
static void observeConsumer(mux_credit_parent_t *p, mux_session_t *s)
{
    const bool up      = ! p->client;
    const bool paused  = tunnelConsumerPaused(p->t, s->child, up) && ! tunnelStreamReaderGone(p->t, s->child, up);
    const bool changed = paused != s->paused;
    if (changed)
    {
        muxPressureRequest(p->config.pressure, &s->pressure, s->arrived, paused);
        s->paused = paused;
        if (! paused)
        {
            enqueue(p, s, kReady);
            progress(p, s, true);
        }
        if (s->opened)
            enqueue(p, s, kFeedback);
    }
    if ((changed || ! tunnelNotifyPending(p->t, s->child, up, kNotifyPressure)) && tunnelCanSend(p->t, s->child, up))
    {
        const bool waiting = tunnelNotifyPressure(p->t, s->child, up, false);
        discard    waiting; // Refusal leaves this session to detach or worker drain.
    }
}

void muxCreditChildProgress(mux_credit_parent_t *p, mux_cid_t cid)
{
    mux_session_t *s = lookup(p, cid);
    assert(s && s->child);
    const bool up = ! p->client;
    if (tunnelNotified(p->t, s->child, up, kNotifyDelivery))
        enqueue(p, s, kReady);
    if (tunnelNotified(p->t, s->child, up, kNotifyPressure | kNotifyReaderGone))
        observeConsumer(p, s);
    if (tunnelNotified(p->t, s->child, up, kNotifyReaderGone))
        enqueue(p, s, kFeedback);
    muxCreditPump(p);
}

void muxCreditObserve(mux_credit_parent_t *p, mux_cid_t cid)
{
    mux_session_t *s = lookup(p, cid);
    assert(s && s->child);
    observeConsumer(p, s);
    if (s->paused && s->opened)
        muxCreditPump(p);
}

/* A carrier turn can reach a child whose Finish has yet to run. Retire
 * the association through the normal Reset path before another visit.
 * A detached session already owns its staged bytes independently. */
static bool admitSession(mux_credit_parent_t *p, mux_session_t *s)
{
    if (! s->child)
        return true;
    if (tunnelDispatchAdmitCallback(s->child, p->t))
    {
        observeConsumer(p, s);
        return true;
    }
    p->config.close(p->t, s->child, true);
    return false;
}

/* Ordered EOF can leave an earlier delivery parked at the reader. Lift
 * FlowPause so the peer can process the final write. Only the original
 * handoff can earn Release for the parked bytes. */
static bool canResume(mux_credit_parent_t *p, mux_session_t *s)
{
    return ! s->child || (! s->pending_delivery && bufferqueueGetLength(s->queue) < p->config.resume_threshold) ||
           tunnelStreamReaderGone(p->t, s->child, ! p->client);
}

static void sendFeedback(mux_credit_parent_t *p, mux_session_t *s)
{
    unlinkSession(p, s, kFeedback);
    if (s->done_sent || ! admitSession(p, s))
        return;
    const bool closing = s->closing && ! s->child && ! s->head;
    const bool flow    = s->opened && ! s->peer_terminal && ! s->terminal_sent && s->paused != s->pause_sent &&
                      (s->paused || canResume(p, s));
    uint8_t flag;
    if (closing && ! s->opened)
    {
        flag      = kMuxFlagOpen;
        s->opened = true;
    }
    else if (closing && ! s->terminal_sent)
    {
        flag             = s->reset ? kMuxFlagReset : kMuxFlagClose;
        s->terminal_sent = true;
    }
    else if (flow)
    {
        flag          = s->paused ? kMuxFlagFlowPause : kMuxFlagFlowResume;
        s->pause_sent = s->paused;
        // A relay can keep our edge open after the reader leaves. A
        // parked handoff may have outlasted the last pressure change.
        if (s->pause_sent)
        {
            const bool waiting = tunnelNotifyReaderGone(p->t, s->child, ! p->client, false);
            discard    waiting; // Retirement and worker drain own remaining work.
        }
        else if (s->child)
            tunnelCancelNotify(p->t, s->child, ! p->client, kNotifyReaderGone);
        muxPressureLocal(
            p->config.pressure, &s->pressure, s->cid, flag, s->arrived, muxPressureQueue(s->queue), p->config.output);
    }
    else if (s->report_due && ! s->paused && s->retired > s->rx.released)
    {
        flag          = kMuxFlagRelease;
        s->report_due = false;
        if (UNLIKELY(! muxCreditRelease(&p->rx, &s->rx, s->retired)))
        {
            LOGF("Credit Mux: invalid local release");
            abortProgramNow(1);
        }
    }
    else if (s->terminal_sent && s->peer_terminal && ! s->pending_delivery && s->retired == s->rx.committed)
    {
        if (s->retired != s->rx.released)
        {
            progress(p, s, true);
            return;
        }
        flag         = kMuxFlagDone;
        s->done_sent = true;
    }
    else
        return;

    sbuf_t *buf = controlBuffer(p, s->cid, flag, s->retired);
    if (flag == kMuxFlagFlowPause)
        muxPressureHandoff(p->config.pressure, s->cid);
    if (s->done_sent && s->peer_done)
        removeSession(p, s);
    else if (! s->done_sent && ((closing && (! s->terminal_sent || s->peer_terminal)) || s->report_due))
        enqueue(p, s, kFeedback);
    sendWire(p, buf);
}

/* The handed-off prefix earns credit only after delivery. */
static void settleDelivery(mux_credit_parent_t *p, mux_session_t *s)
{
    assert(s->pending_delivery);
    s->retired          = s->child && ! s->reset ? s->retired + s->pending_delivery : s->arrived;
    s->pending_delivery = 0;
    progress(p, s, s->child == NULL);
    if (s->child && ! s->paused && s->pause_sent)
        enqueue(p, s, kFeedback);
}

/* Delay only this CID's receive side. The same application can still
 * send a reply and sibling sessions remain runnable. An empty worker
 * queue alone cannot retire bytes parked by a downstream receiver. */
static bool waitForDelivery(mux_credit_parent_t *p, mux_session_t *s)
{
    if (! s->child || s->reset)
        return false;
    if (tunnelNotifyPending(p->t, s->child, ! p->client, kNotifyDelivery))
        return true;
    const bool retained = ! s->paused && bufferqueueGetEntryCount(s->queue);
    if (! s->pending_delivery && ! retained && (s->paused || ! s->peer_terminal))
        return false;
    if (! tunnelDeliveryPending(s->child, ! p->client) && (! retained || tunnelDispatchCanStartBatch(s->child)))
        return false;
    const bool waiting = tunnelNotifyDelivery(p->t, s->child, ! p->client, false);
    discard    waiting; // Refusal leaves the record with detach or worker drain.
    return true;
}

static void deliver(mux_credit_parent_t *p, mux_session_t *s, sbuf_t *buf)
{
    line_t *child = s->child;
    assert(! s->pending_delivery && ! s->paused && sbufGetLength(buf));
    s->pending_delivery = sbufGetLength(buf);
    p->turn_bytes += sbufGetLength(buf);
    lineRef(child);
    muxHandoff(p->t, child, ! p->client, buf);
    if (! p->destroyed && s->child)
        observeConsumer(p, s);
    if (! p->destroyed && ! waitForDelivery(p, s))
        settleDelivery(p, s);
    lineUnref(child);
}

static void handleControl(mux_credit_parent_t *p, const mux_frame_t *frame, uint64_t value)
{
    const mux_cid_t cid = frame->cid;
    if (frame->flags == kMuxFlagPing || frame->flags == kMuxFlagPong)
    {
        if (! p->finishing && p->config.keepalive)
        {
            if (frame->flags == kMuxFlagPing)
            {
                p->pong         = cid;
                p->pong_pending = true;
            }
            else if (p->config.pong)
                p->config.pong(p->t, p->parent, cid);
        }
        return;
    }
    mux_session_t *s = lookup(p, cid);
    if (frame->flags == kMuxFlagOpen)
    {
        if (p->client || s || muxCreditCount(p) >= p->rx.limits.slots)
        {
            failParent(p, cid, "unexpected, duplicate or excess Open");
            return;
        }
        s = newSession(p, cid);
        if (! p->finishing && ! p->grace_at)
            p->config.open(p->t, p->parent, cid);
        if (! p->destroyed && ! s->attached_once)
            beginClose(p, s, true);
        return;
    }

    if (! s || ! s->opened || s->peer_done)
    {
        failParent(p, cid, "control outside live wire session");
        return;
    }
    switch (frame->flags)
    {
    case kMuxFlagFlowPause:
    case kMuxFlagFlowResume:
        if (s->peer_terminal)
        {
            failParent(p, cid, "flow control after terminal marker");
            return;
        }
        muxPressurePeer(p->config.pressure, &s->pressure, cid, frame->flags, s->tx.committed);
        if (p->config.adaptive_window && ! s->peer_paused && frame->flags == kMuxFlagFlowPause)
            muxWindowPause(&s->window, p->initial_window);
        s->peer_paused = frame->flags == kMuxFlagFlowPause;
        enqueue(p, s, kReady);
        break;
    case kMuxFlagRelease:
        if (value == s->tx.released)
            break;
        if (! muxCreditRelease(&p->tx, &s->tx, value))
        {
            failParent(p, cid, "invalid RELEASE offset");
            return;
        }
        if (p->config.adaptive_window)
            muxWindowProgress(&s->window, &s->tx, p->tx.limits.child, s->head != NULL, muxNow(p));
        enqueue(p, s, kReady);
        break;
    case kMuxFlagClose:
    case kMuxFlagReset:
        if (s->peer_terminal)
        {
            failParent(p, cid, "duplicate terminal marker");
            return;
        }
        s->peer_terminal = true;
        beginClose(p, s, false);
        if (frame->flags == kMuxFlagReset && s->child)
            p->config.close(p->t, s->child, true);
        break;
    case kMuxFlagDone:
        if (! s->terminal_sent || ! s->peer_terminal)
        {
            failParent(p, cid, "premature DONE");
            return;
        }
        s->peer_done = true;
        discard muxCreditRelease(&p->tx, &s->tx, s->tx.committed);
        if (s->done_sent)
            removeSession(p, s);
        break;
    default:
        failParent(p, cid, "unknown control");
    }
}

static void receiveData(mux_credit_parent_t *p, mux_session_t *s, stream_input_t *stream, bool can_deliver)
{
    if (! admitSession(p, s))
        return;
    const uint32_t count = (uint32_t) MIN_SIZE(streamAvailable(stream), p->remaining);
    if (! count)
    {
        p->input_ready = false;
        return;
    }
    const bool first = ! p->client && ! s->first_received && s->child;
    if (! can_deliver && (! first || count == p->remaining))
        return;
    if (! p->finishing && s->child && p->config.activity && count > p->observed)
        p->config.activity(p->t, s->child);
    if (first && count < p->remaining)
    {
        // Keep the entire first service request together. No byte earns
        // release while it remains in the carrier's borrowed input.
        p->observed    = count;
        p->input_ready = false;
        return;
    }
    p->observed = 0;
    if (! s->child || s->reset)
    {
        streamConsume(stream, count);
        p->remaining -= count;
        s->arrived += count;
        // A reset may cross the tail of a partially delivered frame.
        // Only the outstanding handoff can retire that earlier prefix.
        if (! s->pending_delivery)
        {
            s->retired = s->arrived;
            progress(p, s, false);
        }
        return;
    }

    sbuf_t *buf = streamTakeBytes(stream, count);
    if (! buf)
        return;
    p->remaining -= count;
    s->arrived += count;
    s->first_received = true;
    if (! p->finishing && ! s->paused && ! s->pending_delivery && ! bufferqueueGetLength(s->queue) &&
        ! tunnelDeliveryPending(s->child, ! p->client))
    {
        deliver(p, s, buf);
        return;
    }

    // Only the first frame preserves a single entry. Pack later pieces
    // together, including one-byte reads, under the advertised credit.
    bool accepted;
    if (first)
    {
        size_t dedicated;
        if (! muxPackedCharge(count, p->padding, &dedicated) || dedicated >= p->config.child_limit)
            accepted = false;
        else
        {
            if (sbufIsSplice(buf) || sbufGetQueueCharge(buf) > dedicated)
            {
                sbuf_t *copy = sbufCreateWithPadding(count, p->padding);
                copy         = sbufMoveRangeTo(p->pool, buf, copy, count, count, p->padding);
                bufferpoolReuseBuffer(p->pool, buf);
                buf = copy;
            }
            accepted = bufferqueueTryPushBack(s->queue, &buf);
        }
        if (! accepted)
            bufferpoolReuseBuffer(p->pool, buf);
        s->first_queued = accepted;
    }
    else
    {
        accepted = s->first_queued ? muxPackedAppendAfterFirst(s->queue, buf, count, p->padding, p->config.child_limit)
                                   : muxPackedAppend(s->queue, buf, count, p->padding, p->config.child_limit);
        bufferpoolReuseBuffer(p->pool, buf);
    }
    if (! accepted)
    {
        LOGW("Credit Mux: receive limit cid=%u", s->cid);
        beginClose(p, s, true);
        return;
    }
    muxPressureSample(p->config.pressure, &s->pressure, muxPressureQueue(s->queue));
    if (! s->paused)
        enqueue(p, s, kReady);
}

/* At the turn boundary, inspect enough of the next frame to distinguish
 * runnable input from a missing fragment. A nonempty DATA header commits
 * credit once. Its remaining length survives until the next body step. */
static void readFrame(mux_credit_parent_t *p, stream_input_t *stream, bool can_deliver)
{
    mux_frame_t *frame = &p->frame;
    if (! p->remaining)
    {
        if (streamAvailable(stream) < kMuxFrameLength)
        {
            p->input_ready = false;
            return;
        }
        const uint8_t *header = streamPeek(stream, kMuxFrameLength);
        if (! header)
            return;
        if (muxInspectHeader(header, frame) != kMuxPeekReady || ! muxCreditFrameValid(frame))
        {
            failParent(p, frame->cid, "invalid frame header");
            return;
        }
        if (frame->flags != kMuxFlagData)
        {
            const size_t size = kMuxFrameLength + frame->length;
            if (streamAvailable(stream) < size)
            {
                p->input_ready = false;
                return;
            }
            if (! can_deliver)
                return;
            uint64_t value = 0;
            if (frame->flags == kMuxFlagRelease)
            {
                const uint8_t *control = streamPeek(stream, size);
                if (! control)
                    return;
                value = muxDecodeRelease(control + kMuxFrameLength);
            }
            streamConsume(stream, size);
            handleControl(p, frame, value);
            return;
        }
        if (! can_deliver && ! frame->length)
            return;
        mux_session_t *s = lookup(p, frame->cid);
        if (! s || ! s->opened || s->peer_terminal ||
            ! muxCreditCommit(&p->rx, &s->rx, p->rx.limits.child, frame->length))
        {
            failParent(p, frame->cid, "unexpected DATA or credit exceeded");
            return;
        }
        streamConsume(stream, kMuxFrameLength);
        p->remaining = frame->length;
        if (! p->remaining)
            return;
    }
    receiveData(p, lookup(p, frame->cid), stream, can_deliver);
}

bool muxCreditHasIncompleteData(const mux_credit_parent_t *p, mux_cid_t cid)
{
    // Only an accepted DATA header sets remaining. The first server-bound
    // prefix can still be in assembly, so its packed queue can be empty.
    return p->remaining && p->frame.cid == cid;
}

size_t muxCreditAssemblyCharge(const mux_credit_parent_t *p)
{
    return p->assembly_charge;
}

static bool settleInput(mux_credit_parent_t *p, stream_input_t *stream);

void muxCreditFinishInput(mux_credit_parent_t *p)
{
    if (p->parent->aborting)
        return;
    stream_input_t *stream = inputStream(tunnelInput(p->t, p->parent, ! p->client));
    if (! muxCreditReady(p))
    {
        if (streamAvailable(stream))
            tunnelFailLine(p->t, p->parent);
        return;
    }

    // Commit complete frames to their existing sessions only. The peer
    // cannot supply another byte, so this path needs no carrier writes.
    p->finishing = true;
    p->input_ready = true;
    for (unsigned n = 0; p->input_ready && ! p->input_failed && ! p->parent->aborting; ++n)
    {
        if (n == kPumpSteps && streamAvailable(stream))
        {
            if (! settleInput(p, stream))
            {
                tunnelFailLine(p->t, p->parent);
                return;
            }
            if (! tunnelFinishIsDeferred(p->t, p->parent))
                tunnelDeferFinish(p->t, p->parent);
            if (! tunnelRequestTurn(p->t, p->parent, ! p->client, true))
                tunnelFailLine(p->t, p->parent);
            return;
        }
        readFrame(p, stream, true);
    }
    if (p->parent->aborting)
        return;

    // A staging refusal or an over-limit receive can still owe a reset.
    // Settle that child before detaching the eligible queues.
    for (mux_session_t *s = p->lists[kClosing].head; s != NULL; s = s->links[kClosing].next)
        if (s->reset && s->child)
            p->config.close(p->t, s->child, true);

    // A known unfinished DATA is settled on its own child at detachment.
    // A partial header or control cannot be attributed to one session.
    if (p->input_failed || (! p->remaining && streamAvailable(stream)))
        tunnelFailLine(p->t, p->parent);
    else if (tunnelFinishIsDeferred(p->t, p->parent))
        tunnelCompleteFinish(p->t, p->parent);
}

static bool writerHeld(mux_credit_parent_t *p, mux_session_t *s)
{
    if (! muxCreditReady(p) || linked(p, s, kOpening) || linked(p, s, kShared) ||
        ! muxCreditAvailable(&p->tx, &s->tx, s->window.size))
        return true;

    // Keep an existing hold through the last handoff. A new small write
    // can wait for an ordinary carrier turn without stopping its producer.
    if ((s->head || p->pending_writer == s->cid) &&
        (muxChildSourcePaused(s->flow, true) || muxOutputBlocked(p->t, p->parent, p->client)))
        return true;
    return s->head && (stagedCharge(s) >= kChildStage / 2 ||
                       p->staging.used.charge >= p->staging.limits.charge - p->staging.limits.charge / 2);
}

static void syncSource(mux_credit_parent_t *p, mux_session_t *s)
{
    if (! s->child)
        return;
    s->flow->wire_paused      = s->closing || writerHeld(p, s);
    s->flow->peer_flow_paused = s->peer_paused;
    muxChildFlowSync(p->t, s->child, s->flow, ! s->closing, p->config.orientation);
}

static bool stageCreditPayload(mux_credit_parent_t *p, mux_session_t *s, sbuf_t *buf)
{
    if (sbufGetQueueCharge(buf) > kChildStage - stagedCharge(s))
        return false;
    if (s->head)
        return bufferqueueTryPushBack(&s->staged, &buf);
    if (! bufferbudgetTryReserve(&p->staging, buf, &s->head_cost))
        return false;
    s->head = buf;
    return true;
}

void muxCreditSend(mux_credit_parent_t *p, mux_cid_t cid, sbuf_t *buf)
{
    mux_session_t *s = lookup(p, cid);
    assert(s && s->child);
    const size_t bytes = sbufGetLength(buf);
    if (! bytes || s->closing)
    {
        if (bytes)
            muxPressureStage(p->config.pressure, &p->staging, bytes);
        bufferpoolReuseBuffer(p->pool, buf);
        return;
    }
    const size_t queued = stagedBytes(s);
    if (p->config.adaptive_window && ! queued && s->tx.committed && s->tx.committed == s->tx.released)
        muxWindowRestart(&s->window, p->initial_window, muxNow(p));
    if (bytes > UINT64_MAX - s->tx.committed - queued || ! stageCreditPayload(p, s, buf))
    {
        LOGW("Credit Mux: resetting cid=%u on staging or offset limit, bytes=%zu queued=%zu", cid, bytes, queued);
        bufferpoolReuseBuffer(p->pool, buf);
        muxPressureStage(p->config.pressure, &p->staging, bytes);
        beginClose(p, s, true);
    }
    else
    {
        if (! s->opened && ! s->first_size)
            s->first_size = (uint32_t) MIN_SIZE(bytes, kMuxMaxDataFrameLength);
        muxPressureStage(p->config.pressure, &p->staging, 0);
        enqueue(p, s, kReady);
    }
    // A handoff can let a producer add more data. Recheck pressure
    // without recursively dispatching the carrier.
    if (p->running)
        syncSource(p, s);
    else
        muxCreditPump(p);
}

static uint32_t available(mux_credit_parent_t *p, mux_session_t *s)
{
    const uint32_t room   = muxCreditAvailable(&p->tx, &s->tx, s->window.size);
    mux_session_t *oldest = p->lists[kOpening].head;
    if (! oldest || oldest == s)
        return room;
    // Accumulate returned shared bytes for a whole opening frame. Other
    // CIDs can continue spending their own protected allowance.
    const uint32_t floor    = p->tx.limits.floor;
    const uint64_t debt     = s->tx.committed - s->tx.released;
    const uint32_t own      = debt < floor ? floor - (uint32_t) debt : 0;
    const uint32_t shared   = p->tx.shared_capacity - p->tx.shared_used;
    const uint32_t reserved = oldest->first_size - floor;
    return min(room, own + (shared > reserved ? shared - reserved : 0U));
}

static sbuf_t *prepareData(mux_credit_parent_t *p, mux_session_t *s, uint32_t count)
{
    sbuf_t *src = s->head;
    sbuf_t *buf = src;
    if (count < sbufGetLength(src))
    {
        sbuf_t *dest = sbufIsSplice(src) ? bufferpoolGetSpliceBuffer(p->pool) : NULL;
        buf          = sbufMoveRangeTo(p->pool, src, dest, count, count, p->padding);
        // A pipe's charge falls as its body is consumed. An ordinary
        // allocation keeps its full charge even for a one-byte suffix.
        bufferbudgetReservationReduce(&s->head_cost, bufferbudgetGetCost(src));
    }
    else
    {
        bufferbudgetReservationRelease(&s->head_cost);
        s->head = bufferqueuePopFrontReserved(&s->staged, &s->head_cost);
    }
    muxRequirePadding(p->t, ! s->opened);
    return muxEncodeDataFrame(p->pool, buf, s->cid, ! s->opened);
}

static void sendData(mux_credit_parent_t *p, mux_session_t *s, uint32_t room)
{
    const size_t   length  = sbufGetLength(s->head);
    const uint32_t quantum = p->lists[kReady].head ? kQuantum : kMuxMaxDataFrameLength;
    const uint32_t count   = s->opened ? min(room, (uint32_t) MIN_SIZE(length, quantum)) : s->first_size;
    assert(count && count <= room);
    sbuf_t *buf = prepareData(p, s, count);
    if (UNLIKELY(! muxCreditCommit(&p->tx, &s->tx, s->window.size, count)))
    {
        LOGF("Credit Mux: prepared DATA exceeds available credit");
        abortProgramNow(1);
    }
    if (p->config.adaptive_window)
        muxWindowAdmit(&s->window, &s->tx, muxNow(p));
    muxPressureCommit(p->config.pressure, count);
    if (p->config.pressure && p->config.pressure->output)
        p->config.pressure->peak_window = max(p->config.pressure->peak_window, s->window.size);
    if (! s->opened && s->paused)
        enqueue(p, s, kFeedback);
    s->opened     = true;
    s->first_size = 0;
    sendWire(p, buf);
    if (p->destroyed)
        return;
    if (UNLIKELY(s->tx.committed == UINT64_MAX && s->child))
    {
        // Every accepted byte is now committed. Close before this producer
        // could start another callback in an exhausted offset space.
        p->config.close(p->t, s->child, false);
        return;
    }
    if (s->child && (tunnelConsumerPaused(p->t, p->parent, p->client) || tunnelPayloadPending(p->parent, p->client)))
        p->pending_writer = s->cid;
    if (s->closing || s->head || ! available(p, s))
        enqueue(p, s, kReady);
    syncSource(p, s);
}

static void visit(mux_credit_parent_t *p, mux_session_t *s, bool writable)
{
    unlinkSession(p, s, kReady);
    if (! admitSession(p, s))
        return;
    const bool waiting_delivery = waitForDelivery(p, s);
    if (s->pending_delivery && ! waiting_delivery)
        settleDelivery(p, s);
    if (s->child &&
        (s->reset || (s->peer_terminal && ! s->paused && ! waiting_delivery && ! bufferqueueGetLength(s->queue))))
    {
        p->config.close(p->t, s->child, s->reset);
        return;
    }
    if (s->child && ! waiting_delivery && ! s->paused && bufferqueueGetLength(s->queue))
    {
        // A whole first frame is exempt from the visit quantum. Later
        // packed entries share a bounded handoff even under reentry.
        sbuf_t *buf =
            s->first_queued
                ? bufferqueuePopFront(s->queue)
                : muxPackedTake(s->queue, MIN_SIZE(kQuantum, bufferqueueGetLength(s->queue)), p->padding, p->pool);
        if (UNLIKELY(! buf))
        {
            LOGF("Credit Mux: invalid packed delivery range");
            abortProgramNow(1);
        }
        s->first_queued = false;
        enqueue(p, s, kReady);
        deliver(p, s, buf);
        return;
    }
    const size_t staged = stagedBytes(s);
    if (s->closing && ! s->child)
    {
        // Crossed local finishes can leave both senders waiting behind
        // FlowPause. The departed sink now discards inbound bytes, so it
        // can release its brake while its own staged suffix waits.
        progress(p, s, true);
        if (! staged || s->pause_sent)
            enqueue(p, s, kFeedback);
        if (! staged)
            return;
    }

    const uint32_t room    = available(p, s);
    const bool     waiting = room == 0 || (! s->opened && room < s->first_size);
    muxPressureBlocked(p->config.pressure, &s->pressure, waiting);
    if (s->peer_paused || ! waiting || s->tx.committed - s->tx.released >= s->window.size)
    {
        unlinkSession(p, s, kOpening);
        unlinkSession(p, s, kShared);
    }
    else if (! s->opened && s->first_size > p->tx.limits.floor)
        enqueue(p, s, kOpening);
    else
        enqueue(p, s, kShared);

    if (staged && ! s->peer_paused && ! waiting)
    {
        if (writable)
        {
            unlinkSession(p, s, kTransport);
            sendData(p, s, room);
            return;
        }
        enqueue(p, s, kTransport);
    }
    syncSource(p, s);
}

/* kTransport holds unsent data. The last submitted DATA may have no
 * suffix, so settle its writer before even a control can use the carrier. */
static void updateTransport(mux_credit_parent_t *p, bool writable)
{
    const bool blocked     = ! writable && muxOutputBlocked(p->t, p->parent, p->client);
    const bool first_block = blocked && ! p->transport_blocked;
    if (p->pending_writer && (writable || first_block))
    {
        mux_session_t *writer = lookup(p, p->pending_writer);
        if (writable)
            p->pending_writer = 0;
        if (writer && writer->child && (blocked || muxChildSourcePaused(writer->flow, true)))
            enqueue(p, writer, kReady);
    }
    if (first_block)
    {
        for (mux_session_t *s = p->lists[kTransport].head; s; s = s->links[kTransport].next)
            enqueue(p, s, kReady);
    }
    p->transport_blocked = blocked;
}

static void wakeWriters(mux_credit_parent_t *p, bool writable)
{
    mux_session_t *s = p->lists[kOpening].head;
    if (s && available(p, s) >= s->first_size)
        enqueue(p, s, kReady);
    s = p->lists[kShared].head;
    if (s && available(p, s))
    {
        unlinkSession(p, s, kShared);
        enqueue(p, s, kReady);
    }
    s = p->lists[kTransport].head;
    if (s && writable)
    {
        unlinkSession(p, s, kTransport);
        enqueue(p, s, kReady);
    }
}

static void expireSession(mux_credit_parent_t *p, mux_session_t *s)
{
    LOGW("Credit Mux: closing deadline cid=%u, staged=%zu, awaiting peer terminal=%u DONE=%u",
         s->cid,
         stagedBytes(s),
         ! s->peer_terminal,
         ! s->peer_done);
    unlinkSession(p, s, kClosing);
    beginClose(p, s, true);
    s->close_at = muxNow(p) + kGraceMs;
    enqueue(p, s, kExpired);
    p->grace_at = p->lists[kExpired].head->close_at;
}

static uint64_t nextDeadline(mux_credit_parent_t *p)
{
    uint64_t deadline = p->handshake_at;
    if (p->grace_at && (! deadline || deadline > p->grace_at))
        deadline = p->grace_at;
    mux_session_t *s = p->lists[kClosing].head;
    if (s && (! deadline || deadline > s->close_at))
        deadline = s->close_at;
    if (p->release_at && (! deadline || deadline > p->release_at))
        deadline = p->release_at;
    return deadline;
}

static bool step(mux_credit_parent_t *p, stream_input_t *stream)
{
    const uint64_t now = muxNow(p);
    if (p->handshake_at && now >= p->handshake_at)
    {
        failParent(p, 0, "handshake timeout waiting for the Credit Mux preface to be exchanged");
        return false;
    }
    if (p->grace_at && now >= p->grace_at)
    {
        failParent(p, p->lists[kExpired].head->cid, "terminal confirmation timeout");
        return false;
    }
    const bool writable = carrierWritable(p);
    if (p->parent->aborting)
        return false;
    updateTransport(p, writable);
    if (! muxCreditReady(p))
    {
        if (! p->sent && (p->client || p->received) && writable)
            sendPreface(p);
        else if (stream && ! p->received && p->input_ready)
            readPreface(p, stream);
        else if (p->lists[kReady].head)
        {
            mux_session_t *s = p->lists[kReady].head;
            unlinkSession(p, s, kReady);
            if (s->reset && s->child)
                p->config.close(p->t, s->child, true);
            else
                syncSource(p, s);
        }
        else
            return false;
        return true;
    }
    if (p->lists[kStartup].head)
    {
        if (muxCreditCount(p) > p->tx.limits.slots)
        {
            mux_session_t *extra = p->lists[kStartup].tail;
            LOGW("Credit Mux: peer slot limit refused unopened cid=%u", extra->cid);
            if (extra->child)
                p->config.close(p->t, extra->child, stagedBytes(extra) != 0);
            if (! p->destroyed)
                removeSession(p, extra);
        }
        else
        {
            mux_session_t *s = p->lists[kStartup].head;
            unlinkSession(p, s, kStartup);
            s->window.size = p->initial_window;
            enqueue(p, s, kReady);
        }
        return true;
    }
    mux_session_t *closing = p->lists[kClosing].head;
    if (closing && closing->close_at <= now)
    {
        expireSession(p, closing);
        return true;
    }
    if (p->release_at && p->release_at <= now)
    {
        mux_session_t *s = p->lists[kDirty].head;
        unlinkSession(p, s, kDirty);
        progress(p, s, true);
        return true;
    }
    if (writable && p->lists[kFeedback].head)
    {
        sendFeedback(p, p->lists[kFeedback].head);
        return true;
    }
    if (writable && p->pong_pending)
    {
        p->pong_pending = false;
        sendWire(p, controlBuffer(p, p->pong, kMuxFlagPong, 0));
        return true;
    }
    wakeWriters(p, writable);
    if (stream && p->input_ready &&
        (p->read_turn || ! p->lists[kReady].head || ! tunnelDispatchCanStartBatch(p->parent)))
    {
        p->read_turn = false;
        readFrame(p, stream, true);
        return true;
    }
    if (p->lists[kReady].head)
    {
        p->read_turn = true;
        visit(p, p->lists[kReady].head, writable);
        return true;
    }
    return false;
}

static bool inputRoom(const mux_credit_parent_t *p, size_t *room)
{
    const size_t charged = p->inbound ? bufferbudgetGetUsage(p->inbound).charge : 0;
    if (charged >= p->config.parent_limit)
        return false;
    *room = p->config.parent_limit - charged - 1;
    return true;
}

static bool settleInput(mux_credit_parent_t *p, stream_input_t *stream)
{
    // At most one incomplete body can survive an exhausted input loop.
    // A yielded turn can also own complete frames awaiting dispatch.
    size_t room;
    if (! inputRoom(p, &room))
        return false;
    if (! p->input_ready)
    {
        if (streamAvailable(stream) > kMuxMaxBufferedFrameLength)
            return false;
        room = MIN_SIZE(room, kMuxMaxDataFrameLength + p->padding + kMuxCreditAssemblyMargin);
    }
    if (! streamSettle(stream, room))
        return false;
    p->assembly_charge = streamRetainedCost(stream).charge;
    return true;
}

enum
{
    kCarrierProgress = kNotifyDelivery | kNotifyDeliveryOrParked | kNotifyWritable
};

void muxCreditParentProgress(mux_credit_parent_t *p)
{
    if (p->finishing)
    {
        muxCreditFinishInput(p);
        return;
    }
    if (p->observed && ! p->input_ready && tunnelNotified(p->t, p->parent, ! p->client, kNotifyTurn))
    {
        mux_session_t *s = lookup(p, p->frame.cid);
        if (! s->child)
        {
            stream_input_t *stream = inputStream(tunnelInput(p->t, p->parent, ! p->client));
            receiveData(p, s, stream, true);
            assert(! streamAvailable(stream));
            p->assembly_charge = 0;
        }
    }
    if (tunnelNotified(p->t, p->parent, p->client, kCarrierProgress) ||
        tunnelNotified(p->t, p->parent, ! p->client, kNotifyTurn))
        muxCreditPump(p);
}

/* An independent pump can supersede an earlier wake before it runs.
 * A completed final write must leave no waiter behind, even if the
 * carrier took a new hold during handoff. */
static void muxWaitForOutput(mux_credit_parent_t *p)
{
    tunnel_t  *t    = p->t;
    line_t    *line = p->parent;
    const bool up   = p->client;
    bool       waiting;
    if (tunnelPayloadPending(line, up))
    {
        // Notice a parked payload once, then wait for actual delivery.
        const bool parked = linePayloadParked(line, up);
        tunnelCancelNotify(t, line, up, kNotifyWritable | (parked ? kNotifyDeliveryOrParked : kNotifyDelivery));
        waiting = parked ? tunnelNotifyDelivery(t, line, up, false) : tunnelNotifyDeliveryOrParked(t, line, up, false);
    }
    else if (tunnelConsumerPaused(t, line, up) &&
             (p->pending_writer || p->pong_pending || p->lists[kFeedback].head || p->lists[kTransport].head ||
              (! p->sent && (p->client || p->received))))
    {
        tunnelCancelNotify(t, line, up, kNotifyDelivery | kNotifyDeliveryOrParked);
        waiting = tunnelNotifyWritable(t, line, up, false);
    }
    else
    {
        tunnelCancelNotify(t, line, up, kCarrierProgress);
        return;
    }
    discard waiting; // Retirement and worker drain own remaining work.
}

static input_result_t pump(mux_credit_parent_t *p, stream_input_t *stream)
{
    if (! p->started || p->finishing || ! tunnelDispatchAdmitCallback(p->parent, p->t))
        return kInputReady;
    if (p->running || p->config.output->pumping)
    {
        // A separate carrier writer or independent pump can still be active
        // when WW delivers a reply. Only the carrier's next turn may read it.
        if (stream && ! settleInput(p, stream))
            p->input_failed = true;
        if (! p->running)
            muxCreditDefer(p);
        return p->input_ready ? kInputBlocked : kInputReady;
    }
    line_t *parent = p->parent;
    lineRef(parent);
    p->running                = true;
    p->turn_bytes             = 0;
    p->config.output->pumping = true;
    unsigned n                = 0;
    while (! p->destroyed && lineCanStartWork(parent, p->t) && ! p->input_failed)
    {
        if (n == kPumpSteps || p->turn_bytes >= kPumpBytes)
        {
            if (stream && p->input_ready && muxCreditReady(p))
                readFrame(p, stream, false);
            break;
        }
        // carrierWritable gates only output. Keep decoding received
        // frames and serving child delivery while a handoff is pending.
        if (! step(p, stream))
            break;
        ++n;
    }
    if (! p->destroyed && lineCanStartWork(parent, p->t))
    {
        p->config.output->pumping = false;
        if (stream && ! streamAvailable(stream))
            p->input_ready = false;
        if (p->input_failed || (stream && ! settleInput(p, stream)))
            failParent(p, 0, "carrier input limit");
        else
        {
            if (n == kPumpSteps || p->turn_bytes >= kPumpBytes)
                muxCreditDefer(p);
            else
                muxWaitForOutput(p);
            if (! muxCreditSchedule(p, nextDeadline(p)))
                failParent(p, 0, "timer admission refused");
            else if (p->check_idle && ! muxCreditCount(p) && ! muxParentOutputBusy(p->config.output) &&
                     ! tunnelPayloadPending(parent, p->client))
            {
                p->check_idle = false;
                if (p->config.idle)
                    p->config.idle(p->t, parent);
            }
        }
    }
    p->running = false;
    const bool waiting = ! p->destroyed && p->input_ready;
    if (p->destroyed)
        freeParent(p);
    else if (! stream && waiting && (! p->received || p->sent))
        tunnelResumeInput(p->t, parent, ! p->client);
    lineUnref(parent);
    return waiting ? kInputBlocked : kInputReady;
}

void muxCreditPump(mux_credit_parent_t *p)
{
    discard pump(p, NULL);
}

void muxCreditStart(mux_credit_parent_t *p)
{
    assert(! p->started);
    p->started      = true;
    p->handshake_at = muxNow(p) + kHandshakeMs;
    muxCreditPump(p);
}

input_result_t muxCreditReceive(mux_credit_parent_t *p, stream_input_t *stream)
{
    p->input_ready = streamAvailable(stream) != 0;
    return pump(p, stream);
}
