#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

/* WW reports Payload charges only. A control can change pressure without
 * changing this charge. The binding outlives its CID and Mux slot so a
 * later forward can still grow the charge after the parent has retired. */
struct mux_receive_binding_s
{
    mux_receive_binding_t   *prev, *next;
    mux_receive_group_t     *group;
    tunnel_budget_observer_t observer;
    mux_line_t              *child; // Only while the CID is live.
    line_t                  *line;
    void (*release_slot)(tunnel_t *);
    local_idle_item_t *idle;
    size_t             charge;
    uint64_t           first_attempt;
    bool               upstream;
    bool               awaiting_attempt;
    bool               blocked;
    bool               notify;
    bool               refused;
};

size_t muxReactiveClosingCount(const mux_receive_group_t *group)
{
    // Close can retire the CID while WW still owes delivery or Finish.
    // A writer draining its final input keeps the CID until cleanup.
    size_t count = 0;
    for (const mux_receive_binding_t *binding = group->head; binding; binding = binding->next)
        if (! binding->child || tunnelFinishIsDeferred(group->owner, binding->line))
            ++count;
    return count;
}

void muxReactiveWorkerCheck(const mux_reactive_worker_t *worker)
{
    if (UNLIKELY(worker->bindings || worker->detached_count || worker->blocked_count || worker->blocked_charge))
    {
        LOGF("Mux: outstanding receive bindings after worker drain");
        abortProgramNow(1);
    }
    bufferbudgetAssertEmpty(&worker->detached);
}

static bool updateBinding(void *userdata, size_t charge, bool parked)
{
    mux_receive_binding_t *binding = userdata;
    mux_receive_group_t   *group   = binding->group;
    const size_t           old     = binding->charge;
    if (group->detached)
    {
        mux_reactive_worker_t *worker = group->worker;
        const mux_limits_t    *limits = group->limits;
        const size_t           count  = worker->blocked_count - binding->blocked;
        const size_t           used   = worker->blocked_charge - (binding->blocked ? old : 0);
        // Refusal stops new admission. Charge releases must always succeed.
        if (binding->refused)
            parked = false;
        if (parked &&
            ((limits->detached_child_limit && muxQueueChargeWouldReachLimit(count, 1, limits->detached_child_limit)) ||
             (limits->detached_buffer_limit &&
              muxQueueChargeWouldReachLimit(used, charge, limits->detached_buffer_limit)) ||
             charge > SIZE_MAX - used))
        {
            // WW can probe additional space for an optional replacement.
            // On refusal the old storage and any blocked quota remain live.
            // A refused parking transition still needs cancellation to
            // release storage without trying to acquire the quota again.
            if (charge == old)
                binding->refused = true;
            return false;
        }
        if (charge > old && ! muxMemoryAcquire(group->memory, charge - old))
            return false;
        if (charge < old)
            muxMemoryRelease(group->memory, old - charge);
        binding->blocked       = parked;
        worker->blocked_count  = count + parked;
        worker->blocked_charge = used + (parked ? charge : 0);
    }
    binding->charge = charge;
    return true;
}

static void releaseBinding(void *userdata)
{
    mux_receive_binding_t *binding = userdata;
    mux_receive_group_t   *group   = binding->group;
    assert(! binding->child && ! binding->charge && ! binding->blocked);
    if (binding->prev)
        binding->prev->next = binding->next;
    else
        group->head = binding->next;
    if (binding->next)
        binding->next->prev = binding->prev;
    if (binding->idle && UNLIKELY(! localidletableRemoveIdleItem(binding->idle->table, binding->idle)))
    {
        LOGF("MuxServer: lost a live service idle item after CID retirement");
        abortProgramNow(1);
    }
    if (binding->release_slot)
        binding->release_slot(group->owner);
    --group->worker->bindings;
    if (group->detached)
    {
        --group->worker->detached_count;
        if (! group->head)
        {
            bufferbudgetAssertEmpty(&group->budget);
            memoryFree(group);
        }
    }
    memoryFree(binding);
}

void muxReactiveWireProgress(mux_line_t *child)
{
    mux_receive_binding_t *binding  = child->binding;
    mux_line_t            *parent   = child->parent;
    tunnel_t              *t        = child->t;
    const bool             upstream = binding->upstream;
    if (child->close_state != kMuxChildCloseOpen || ! muxParentActive(t, parent->l))
        return;

    const bool parked = linePayloadParked(child->l, upstream);
    muxReactiveRevisit(child, upstream);
    // Finish can wait behind a writer held by the peer. Once the local
    // reader leaves, its wire Pause must no longer hold the peer's reply.
    const bool departed = tunnelStreamReaderGone(t, child->l, upstream);
    if (! departed && ! tunnelCanSend(t, child->l, upstream))
        return;
    if (! departed)
        muxWaitForConsumer(child, upstream);
    if (! child->open_frame_submitted)
        return;

    const size_t threshold = binding->group->limits->child_buffer_resume_threshold;
    const size_t bytes     = lineQueuedCost(child->l, upstream).bytes;
    const bool   high      = threshold && bytes >= threshold;
    const bool   consumer  = tunnelConsumerPaused(t, child->l, upstream);
    const bool   pause     = ! departed && (consumer || high);
    if (! high || parked || linePayloadAttempts(child->l, upstream) != binding->first_attempt)
        binding->awaiting_attempt = false;

    if (pause == child->flow_paused_sent)
        return;
    if (pause)
    {
        // A fresh cross-line handoff can go straight through. Give it
        // one turn. Further arrivals must not restart this observation.
        if (! consumer && binding->awaiting_attempt)
            return;
        if (child->pressure)
            muxPressureRequest(
                &parent->parent_state->pressure, &child->pressure->child, child->pressure->decoded, true);
    }
    else if (! departed && (parked || (! threshold && lineQueuedPayloadCount(child->l, upstream))))
        return;
    const uint8_t flag    = pause ? kMuxFlagFlowPause : kMuxFlagFlowResume;
    sbuf_t       *control = muxControlFrame(t, parent->l, child->connection_id, flag, false);
    discard       muxSendParentOutput(t, parent->l, control, child, flag);
}

void muxReactiveObserve(mux_line_t *child)
{
    mux_receive_binding_t *binding = child->binding;
    if (! binding || child->close_state != kMuxChildCloseOpen || ! lineCanStartWork(child->l, child->t))
        return;
    mux_parent_state_t *state     = child->parent->parent_state;
    const bool          upstream  = binding->upstream;
    const size_t        threshold = state->limits->child_buffer_resume_threshold;
    if (child->pressure)
        muxPressureSample(&state->pressure, &child->pressure->child, muxPressureDirection(child->l, upstream));
    const bool high = threshold && lineQueuedCost(child->l, upstream).bytes >= threshold;
    // Delivery can fall below the threshold after the pre-attempt
    // decision has run. A later fresh crossing needs its own baseline
    // even when the previous traversal needed no further wire decision.
    if (! high)
        binding->awaiting_attempt = false;
    else if (! binding->awaiting_attempt && ! child->flow_paused_sent)
    {
        binding->first_attempt    = linePayloadAttempts(child->l, upstream);
        binding->awaiting_attempt = ! linePayloadParked(child->l, upstream);
    }
    if (! high && ! child->flow_paused_sent && ! tunnelConsumerPaused(child->t, child->l, upstream) &&
        (! state->reading_frame || state->read_frame.cid != child->connection_id))
        return;
    const bool waiting = tunnelRequestTurn(child->t, child->l, upstream, false);
    discard    waiting; // Closing or quiescing needs no wire feedback.
}

/* Queue and gate changes can independently alter the wire decision. */
static void bindingChanged(void *userdata)
{
    mux_receive_binding_t *binding = userdata;
    if (binding->child)
        muxReactiveObserve(binding->child);
}

bool muxReactiveBind(mux_line_t *parent, mux_line_t *child)
{
    mux_receive_group_t *group    = parent->parent_state->receive;
    const bool           upstream = ! muxToCarrierUpstream(parent);
    if (! lineTryRebindBudget(child->t, child->l, upstream, &group->budget, group->limits->child_buffer_limit))
        return false;

    mux_receive_binding_t *binding = memoryAllocateZero(sizeof(*binding));
    binding->group                 = group;
    binding->line                  = child->l;
    binding->child                 = child;
    binding->upstream              = upstream;
    binding->charge                = lineInputCost(child->l, upstream).charge;
    binding->next                  = group->head;
    if (group->head)
        group->head->prev = binding;
    group->head = binding;
    ++group->worker->bindings;
    child->binding    = binding;
    binding->observer = (tunnel_budget_observer_t) {
        .context = binding,
        .update  = updateBinding,
        .changed = bindingChanged,
        .release = releaseBinding,
    };
    lineObserveBudget(child->t, child->l, upstream, &binding->observer);
    return true;
}

/* A service can remain in WW after CID retirement, for instance with an
 * earlier Payload parked behind a socket write. Keep its existing idle
 * deadline and node reservation independent of the retired Mux slot. */
static void expireService(local_idle_item_t *item)
{
    mux_receive_binding_t *binding = item->userdata;
    assert(binding->idle == item && ! binding->child);
    binding->idle = NULL;
    if (item->table && UNLIKELY(! localidletableRemoveIdleItem(item->table, item)))
    {
        LOGF("MuxServer: failed to remove an expired service idle item");
        abortProgramNow(1);
    }
    tunnelFailLine(binding->group->owner, binding->line);
}

void muxReactiveUnlink(mux_line_t *child)
{
    mux_receive_binding_t *binding = child->binding;
    if (child->child_slot_reserved)
    {
        assert(child->role->release_slot);
        binding->release_slot      = child->role->release_slot;
        child->child_slot_reserved = false;
        if (child->child_idle_item)
        {
            binding->idle           = child->child_idle_item;
            child->child_idle_item  = NULL;
            binding->idle->userdata = binding;
            binding->idle->cb       = expireService;
        }
    }
    binding->child = NULL;
    child->binding = NULL;
    tunnelCancelNotify(child->t, child->l, binding->upstream, kNotifyTurn | kNotifyPressure);
    muxReactiveForgetWriter(child);
}

static void endChild(tunnel_t *t, line_t *line, bool writer_upstream)
{
    if (tunnelFinishIsDeferred(t, line))
    {
        // Retirement releases the obsolete Data item at Mux. Aborting the
        // whole line would also cancel decoded bytes held beyond a relay.
        if (tunnelInputHasItem(t, line, writer_upstream))
            tunnelCompleteFinish(t, line);
        else
            tunnelFailLine(t, line); // The promised empty Open/Close pair never reached the carrier.
        return;
    }
    tunnelDiscardInput(t, line, writer_upstream);
    tunnelCloseFrom(t, line);
}

void muxReactiveCloseChild(mux_line_t *child)
{
    mux_line_t *parent  = child->parent;
    line_t     *carrier = parent->l;
    tunnel_t   *t       = child->t;
    child->close_state  = kMuxChildCloseLocalPending;
    muxLeaveConnection(child);
    endChild(t, child->l, muxToCarrierUpstream(parent));
    muxReactiveWakeWriter(parent);
    if (muxParentActive(t, carrier) && ! parent->children_count && parent->role->idle)
        parent->role->idle(t, carrier);
}

void muxReactiveDetachParent(mux_line_t *parent)
{
    mux_parent_state_t    *state  = parent->parent_state;
    mux_receive_group_t   *group  = state->receive;
    mux_reactive_worker_t *worker = group->worker;
    // Forced loss skips the parser's orderly end-of-input check.
    // Remember the live recipient of a Data suffix that cannot arrive.
    // Its binding must still transfer before any sibling can run.
    mux_receive_binding_t *truncated = NULL;
    muxReactiveReleaseInput(state);

    // Every routing link and writer hold must be gone before settlement
    // can expose a sibling. A retired CID can still have a live binding.
    while (parent->child_next)
    {
        mux_line_t *child = parent->child_next;
        if (muxReactiveHasPendingData(child) && ! tunnelStreamReaderGone(parent->t, child->l, child->binding->upstream))
            truncated = child->binding;
        child->binding->notify = true;
        child->close_state     = kMuxChildCloseLocalPending;
        muxLeaveConnection(child);
    }
    state->receive = NULL;
    const size_t held  = muxMemoryDetachQueues(group->memory, &state->memory_charge, &group->budget);
    if (group->memory->limit)
    {
        // A pending WW Finish keeps its binding but spends no Mux capacity.
        // Return the unused receive reservation now. The writer remains
        // covered until WW releases its carrier binding.
        assert(held <= group->limits->parent_buffer_limit);
        const uint64_t unused = group->limits->parent_buffer_limit - held;
        state->memory_charge -= unused;
        muxMemoryRelease(group->memory, unused);
    }
    if (! group->head)
    {
        bufferbudgetAssertEmpty(&group->budget);
        memoryFree(group);
        return;
    }

    group->detached = true;
    for (mux_receive_binding_t *binding = group->head; binding; binding = binding->next)
    {
        assert(binding->charge == lineInputCost(binding->line, binding->upstream).charge);
        ++worker->detached_count;
        // A refusal leaves this direction charged to the old budget.
        // Its independent record survives until WW cancels the last byte.
        if (! lineTryRebindBudget(
                parent->t, binding->line, binding->upstream, &worker->detached, group->limits->child_buffer_limit) ||
            ! updateBinding(binding, binding->charge, linePayloadParked(binding->line, binding->upstream)))
            binding->refused = true;
    }
    const bool stopping = wloopIsQuiescing(getCurrentWorkerLoop());
    for (mux_receive_binding_t *binding = group->head, *next; binding; binding = next)
    {
        next = binding->next;
        if (binding == truncated || binding->refused || stopping)
            tunnelFailLine(parent->t, binding->line);
        else if (binding->notify)
            endChild(parent->t, binding->line, ! binding->upstream);
    }
}
