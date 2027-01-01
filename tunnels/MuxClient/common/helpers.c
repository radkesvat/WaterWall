#include "MuxClient/parent.h"

#include "loggers/network_logger.h"

bool muxclientCheckConnectionIsExhausted(muxclient_tstate_t *ts, muxclient_lstate_t *ls)
{
    assert(ls->is_child == false);

    if (ls->connection_id == kMuxCidMax)
    {
        LOGE("MuxClient: Connection exhausted, connection id reached maximum value: %u", kMuxCidMax);
        return true;
    }

    if (muxChildCount(ls) >= ts->limits.max_children ||
        (ls->parent_state->credit != NULL && ! muxCreditCanAttach(ls->parent_state->credit)))
    {
        return true;
    }

    if (ts->concurrency_mode == kConcurrencyModeTimer)
    {
        if (wloopNowMonotonicMS(getWorkerLoop(lineGetWID(ls->l))) < ts->concurrency_duration + ls->creation_epoch)
        {
            return false; // Connection is not exhausted yet
        }
        return true;
    }

    if (ts->concurrency_mode == kConcurrencyModeCounter)
    {
        if (ls->connection_id < ts->concurrency_capacity)
        {
            return false; // Connection is not exhausted yet
        }
        return true;
    }

    if (ts->concurrency_mode == kConcurrencyModeFixedConnectionsCount)
    {
        return false;
    }

    assert(false);
    return true;
}

static line_t **muxclientFixedParentSlot(muxclient_tstate_t *ts, wid_t wid, uint32_t index)
{
    return &ts->fixed_parent_lines[((size_t) wid * (size_t) ts->fixed_connections_count) + (size_t) index];
}

static void muxclientRetireParent(muxclient_lstate_t *parent)
{
    // Cleanup of an old carrier can run after the slot has been reused.
    line_t **slot = parent->parent_state->selection_slot;
    if (slot && *slot == parent->l)
        *slot = NULL;
    parent->selection_retired = true;
    muxclientDisarmKeepalive(parent);
}

static void muxclientParentStatsLogTask(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    assert(ts->log_main_line_stats);
    muxLogParentStats(lineGetState(parent_l, t), ts->flow_control, ts->selector_source, ts->adaptive_window);
    muxclientScheduleParentStatsLog(t, parent_l);
}

void muxclientScheduleParentStatsLog(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    if (! ts->log_main_line_stats)
    {
        return;
    }

    /* Optional statistics sampling is intentionally lossy under pressure. */
    const line_task_submit_result_e result =
        lineScheduleDelayedTask(parent_l, muxclientParentStatsLogTask, kMuxMainLineStatsLogIntervalMs, t, NULL);
    discard result;
}

void muxclientRegisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls)
{
    muxclient_worker_state_t *worker = &ts->worker_states[lineGetWID(ls->l)];
    muxclient_parent_state_t *state  = ls->parent_state;
    assert(! state->owned);
    if (UNLIKELY(++worker->next_parent_id == 0))
    {
        LOGF("MuxClient: parent selection identity exhausted");
        abortProgramNow(1);
    }
    state->selection_id = worker->next_parent_id;
    state->owner_next = worker->owned_parents;
    if (state->owner_next != NULL)
    {
        state->owner_next->parent_state->owner_prev = ls;
    }
    worker->owned_parents = ls;
    state->owned          = true;
}

static void muxclientUnregisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls)
{
    muxclient_worker_state_t *worker = &ts->worker_states[lineGetWID(ls->l)];
    muxclient_parent_state_t *state  = ls->parent_state;
    assert(state->owned);
    if (state->stall_retired)
    {
        if (UNLIKELY(worker->stall_retired_parents == 0))
        {
            LOGF("MuxClient: stalled-parent retirement count underflow");
            abortProgramNow(1);
        }
        --worker->stall_retired_parents;
        state->stall_retired = false;
    }
    if (state->owner_prev != NULL)
    {
        state->owner_prev->parent_state->owner_next = state->owner_next;
    }
    else
    {
        assert(worker->owned_parents == ls);
        worker->owned_parents = state->owner_next;
    }
    if (state->owner_next != NULL)
    {
        state->owner_next->parent_state->owner_prev = state->owner_prev;
    }
    state->owner_prev = NULL;
    state->owner_next = NULL;
    state->owned      = false;
}

static void muxclientCreateParentLine(tunnel_t *t, wid_t wid, line_t **selection_slot)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    if (! muxMemoryReserveParent(&ts->memory_budget, tunnelGetNode(t)))
        return;

    // Line-state destruction settles the reservation, including failed startup.
    line_t *parent_l = lineCreateForTunnel(t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parent_l), IP_PROTO_TCP);
    muxclient_lstate_t *parent_ls = lineGetState(parent_l, t);

    muxclientLinestateInitialize(t, parent_ls, parent_l, false, 0);
    muxclientRegisterParent(ts, parent_ls);
    if (parent_ls->parent_finishing)
    {
        tunnelFailLine(t, parent_l);
        return;
    }
    assert(*selection_slot == NULL);
    parent_ls->parent_state->selection_slot = selection_slot;
    *selection_slot = parent_l;

    /* Selection runs in child Init. The fresh carrier's Init queues on
     * another line and the credit pump waits behind that Init. */
    tunnelNextUpstreamInit(t, parent_l);
    if (parent_ls->parent_state->credit != NULL)
        muxCreditStart(parent_ls->parent_state->credit);
    muxclientScheduleParentStatsLog(t, parent_l);
}

void muxclientCloseIdleExhaustedParent(muxclient_lstate_t *parent)
{
    assert(parent->is_child == false);
    assert(muxChildCount(parent) == 0);

    if (parent->parent_state->stall_retired)
    {
        /* A watchdog-expired idle parent must not wait for paused final output. */
        muxclientCloseParent(parent->t, parent->l);
        return;
    }
    muxclientRetireParent(parent);
    // A final local Finish can leave a wire session waiting for progress or DONE.
    if (parent->parent_state->credit != NULL && muxCreditCount(parent->parent_state->credit) != 0)
        return;
    mux_parent_output_t *output = &parent->parent_state->output;
    // A capacity stall can outlive the last writer. Retire an exhausted
    // carrier once it owes neither a frame nor a delivery.
    if (! muxOutputCount(output))
        tunnelCancelNotify(parent->t, parent->l, true, kNotifyWritable);
    if (muxParentOutputBusy(output) || muxOutputCount(output) != 0)
    {
        return;
    }
    muxclientCloseParent(parent->t, parent->l);
}

void muxclientRetireUnresponsiveParent(tunnel_t *t, line_t *carrier)
{
    if (! carrier)
        return;
    muxclient_lstate_t *parent = lineGetState(carrier, t);
    assert(parent->parent_state->selection_slot && *parent->parent_state->selection_slot == carrier);
    if (! muxParentActive(t, carrier))
    {
        // EOF can leave the endpoint attached while earlier input drains.
        // Retire selection now without shortening that ordered close.
        muxclientRetireParent(parent);
        return;
    }
    muxclient_tstate_t       *ts     = tunnelGetState(t);
    const wid_t               wid    = lineGetWID(carrier);
    muxclient_worker_state_t *worker = &ts->worker_states[wid];
    const uint64_t age = muxclientUnansweredPingMS(ts, parent->parent_state, wloopNowMonotonicMS(getWorkerLoop(wid)));
    if (! ts->keepalive || age < ts->pong_timeout_ms)
        return;
    if (muxChildCount(parent) == 0 &&
        (parent->parent_state->credit == NULL || muxCreditCount(parent->parent_state->credit) == 0))
    {
        LOGW("MuxClient: closing idle parent after missing Pong wid=%u unanswered-ms=%llu",
             (unsigned int) wid,
             (unsigned long long) age);
        muxclientCloseParent(t, carrier);
    }
    else
    {
        const uint32_t limit =
            ts->concurrency_mode == kConcurrencyModeFixedConnectionsCount ? ts->fixed_connections_count : 1;
        if (worker->stall_retired_parents >= limit)
            return;
        LOGW("MuxClient: retiring parent after missing Pong wid=%u children=%u unanswered-ms=%llu",
             (unsigned int) wid,
             muxChildCount(parent),
             (unsigned long long) age);
        muxclientRetireParent(parent);
        parent->parent_state->stall_retired = true;
        ++worker->stall_retired_parents;
    }
}

static uint64_t muxclientMix64(uint64_t value)
{
    value ^= value >> 30U;
    value *= UINT64_C(0xBF58476D1CE4E5B9);
    value ^= value >> 27U;
    value *= UINT64_C(0x94D049BB133111EB);
    return value ^ (value >> 31U);
}

static line_t *muxclientGetFixedParentLineForNewChild(tunnel_t *t, muxclient_tstate_t *ts, wid_t wid)
{
    assert(ts->fixed_connections_count > 0);
    muxclient_worker_state_t *worker = &ts->worker_states[wid];
    if (UNLIKELY(++worker->next_child_key == 0))
    {
        LOGF("MuxClient: child selection identity exhausted");
        abortProgramNow(1);
    }
    const uint64_t child_key = worker->next_child_key;

    for (uint32_t i = 0; i < ts->fixed_connections_count; ++i)
    {
        line_t **slot = muxclientFixedParentSlot(ts, wid, i);
        muxclientRetireUnresponsiveParent(t, *slot);

        // A budget can fit fewer parents than there are fixed slots.
        // Keep existing candidates eligible when this slot cannot be filled.
        if (*slot == NULL)
            muxclientCreateParentLine(t, wid, slot);
    }

    const uint64_t now          = wloopNowMonotonicMS(getWorkerLoop(wid));
    line_t        *best         = NULL;
    uint64_t       best_score   = 0;
    uint64_t       best_id      = 0;
    bool           best_suspect = true;

    for (uint32_t i = 0; i < ts->fixed_connections_count; ++i)
    {
        line_t *parent_l = *muxclientFixedParentSlot(ts, wid, i);
        if (parent_l == NULL || ! muxParentActive(t, parent_l))
            continue;

        muxclient_lstate_t *parent_ls = lineGetState(parent_l, t);
        assert(! parent_ls->is_child && ! parent_ls->selection_retired);

        if (muxclientCheckConnectionIsExhausted(ts, parent_ls))
        {
            continue;
        }

        const muxclient_parent_state_t *state = parent_ls->parent_state;
        const bool                      suspect =
            ts->keepalive && muxclientUnansweredPingMS(ts, state, now) >= max(1U, ts->pong_timeout_ms / 4U);
        const uint64_t score = muxclientMix64(child_key ^ muxclientMix64(state->selection_id));
        if (best == NULL || (best_suspect && ! suspect) ||
            (suspect == best_suspect && (score > best_score || (score == best_score && state->selection_id > best_id))))
        {
            best         = parent_l;
            best_score   = score;
            best_id      = state->selection_id;
            best_suspect = suspect;
        }
    }
    return best;
}

line_t *muxclientGetParentLineForNewChild(tunnel_t *t, line_t *child_l)
{
    muxclient_tstate_t *ts  = tunnelGetState(t);
    wid_t               wid = lineGetWID(child_l);

    if (ts->concurrency_mode == kConcurrencyModeFixedConnectionsCount)
    {
        return muxclientGetFixedParentLineForNewChild(t, ts, wid);
    }

    line_t **slot = &ts->worker_states[wid].selectable_parent;
    muxclientRetireUnresponsiveParent(t, *slot);
    if (*slot)
    {
        muxclient_lstate_t *parent = lineGetState(*slot, t);
        if (! muxclientCheckConnectionIsExhausted(ts, parent))
            return *slot;

        if (muxChildCount(parent))
            muxclientRetireParent(parent);
        else
            muxclientCloseIdleExhaustedParent(parent);
    }

    muxclientCreateParentLine(t, wid, slot);
    return *slot;
}

void muxclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    muxclient_lstate_t *ls = lineGetState(line, t);
    if (! ls->l)
        return; // Transport refusal before resource acquisition.
    if (ls->is_child)
        muxCleanupChild(ls, reason);
    else
    {
        muxclientRetireParent(ls);
        if (ls->parent_state->owned)
            muxclientUnregisterParent(tunnelGetState(t), ls);
    }
    muxclientLinestateDestroy(ls);
}

void muxclientCloseParent(tunnel_t *t, line_t *parent_l)
{
    /* Stop selection immediately, including when a child initiated the
     * request. The owner inventory and budgets survive until cleanup. */
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    parent->parent_finishing   = true;
    muxclientRetireParent(parent);
    // A cross-line close waits behind both inputs. A watchdog
    // can abandon whole outgoing frames. An idle carrier also has no
    // recipient for reads parked behind a parser that will no longer run.
    if (! parent->parent_state->credit &&
        (tunnelPayloadPending(parent_l, true) || tunnelReceiverPayloadPending(t, parent_l, false)))
    {
        // Later transforms may already have handed off only part of
        // a frame. Abandoning that stream requires carrier failure.
        if (tunnelReceiverPayloadCount(t, parent_l, true) != lineQueuedPayloadCount(parent_l, true))
        {
            tunnelFailLine(t, parent_l);
            return;
        }
        lineRef(parent_l);
        tunnelDiscardInput(t, parent_l, true);
        if (lineCanStartWork(parent_l, t))
            tunnelDiscardInput(t, parent_l, false);
        if (lineCanStartWork(parent_l, t))
            tunnelCloseFrom(t, parent_l);
        lineUnref(parent_l);
        return;
    }
    tunnelCloseFrom(t, parent_l);
}
