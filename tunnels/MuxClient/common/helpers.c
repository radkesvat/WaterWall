#include "MuxClient/parent.h"

#include "loggers/network_logger.h"

static void muxclientDeliverDeferredChild(tunnel_t *t, line_t *child_l, bool stopping);

static void muxclientDeferChild(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_tstate_t    *ts     = tunnelGetState(t);
    const wid_t            wid    = lineGetWID(child->l);
    mux_deferred_closes_t *closes = &ts->worker_states[wid].deferred_closes;
    muxDeferredCloseAdd(closes, &child->deferred_close, child->l);
    muxDeferredClosesSchedule(closes, t, wid, muxclientDeliverDeferredChild);
}

void muxclientReconcileOpeningPause(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_lstate_t        *parent = child->parent;
    const mux_parent_output_t *output = &parent->parent_state->output;
    /* The receiver can answer the first Open/Data with Resume or Close.
     * On a paused carrier the admitted batch already belongs to its FIFO.
     * Otherwise give a queued handoff its turn before issuing FlowPause. */
    if (! output->transport_paused &&
        (linePendingDispatchCount(parent->l) || bufferqueueGetEntryCount(&output->pending)))
    {
        child->opening_pause_pending = true;
        muxclientDeferChild(t, child);
        return;
    }
    child->opening_pause_pending = false;
    discard muxclientReactiveSendPause(t, parent->l, parent, child->l, child);
}

/* The next queued write and an ordered peer Close must both wait for
 * feedback from the last handoff. One worker wake covers all siblings. */
bool muxclientWaitForChildFeedback(tunnel_t *t, muxclient_lstate_t *child)
{
    if (child->paused ||
        (bufferqueueGetEntryCount(&child->pending_child_data) == 0 && ! tunnelDispatchHasFeedback(child->l)) ||
        tunnelDispatchCanStartBatch(child->l))
        return false;
    muxclientDeferChild(t, child);
    return true;
}

bool muxclientDeferOpenChildInput(tunnel_t *t, muxclient_lstate_t *child)
{
    assert(child->close_state == kMuxClientChildCloseOpen && child->parent != NULL);
    /* A later carrier input or local Resume must respect the same deferred turn. */
    if (child->deferred_close.line != NULL)
        return true;
    if (child->parent->parent_state->child_close_depth == 0)
        return false;
    muxclientDeferChild(t, child);
    return true;
}

static void muxclientCancelDeferredChild(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    muxDeferredCloseRemove(&ts->worker_states[lineGetWID(child->l)].deferred_closes, &child->deferred_close);
}

/* Owner-worker registry. The local reason is membership, not an emitted Pause. */
static void muxclientAddLocalHold(muxclient_lstate_t *child)
{
    if (child->child_flow.parent_write_paused)
        return;
    assert(child->parent != NULL && child->close_state == kMuxClientChildCloseOpen);
    muxHoldAdd(&child->parent->parent_state->local_holds, &child->child_flow);
}

static void muxclientRemoveLocalHold(muxclient_lstate_t *child)
{
    if (! child->child_flow.parent_write_paused)
        return;
    assert(child->parent != NULL);
    muxHoldRemove(&child->parent->parent_state->local_holds, &child->child_flow);
}

void muxclientJoinConnection(muxclient_lstate_t *parent, muxclient_lstate_t *child)
{
    assert(child != NULL && parent != NULL && child->is_child && (parent->is_child == false));
    if (UNLIKELY(parent->parent_state == NULL || parent->children_count == UINT32_MAX ||
                 muxclientFindChildByConnectionId(parent, child->connection_id) != NULL))
    {
        LOGF("MuxClient: duplicate CID insertion or parent child-count overflow");
        abortProgramNow(1);
    }
    if (UNLIKELY(
            ! muxclient_child_map_t_insert(&parent->parent_state->child_map, child->connection_id, child).inserted))
    {
        LOGF("MuxClient: failed to publish child CID index entry");
        abortProgramNow(1);
    }
    // A newly joining child owns an empty queue.
    assert(bufferqueueGetEntryCount(&child->pending_child_data) == 0);
    bufferqueueAttachBudget(&child->pending_child_data, &parent->parent_state->child_queue_budget);
    child->parent = parent;

    child->child_next = parent->child_next;
    child->child_prev = NULL;

    if (parent->child_next != NULL)
    {
        parent->child_next->child_prev = child;
    }

    parent->child_next = child;

    parent->children_count++;
    if (parent->parent_state->credit != NULL)
        muxCreditAttach(parent->parent_state->credit,
                        child->connection_id,
                        child->l,
                        &child->child_flow,
                        &child->pending_child_data);
}

void muxclientLeaveConnection(muxclient_lstate_t *child)
{
    if (UNLIKELY(child == NULL || ! child->is_child || child->parent == NULL))
    {
        LOGF("MuxClient: attempted to unlink a child without a live parent link");
        abortProgramNow(1);
    }

    muxclient_lstate_t        *parent = child->parent;
    muxclient_child_map_t_iter indexed =
        muxclient_child_map_t_find(&parent->parent_state->child_map, child->connection_id);
    if (UNLIKELY(indexed.ref == muxclient_child_map_t_end(&parent->parent_state->child_map).ref ||
                 indexed.ref->second != child))
    {
        LOGF("MuxClient: child CID index disagrees with ownership list");
        abortProgramNow(1);
    }
    muxclient_child_map_t_erase_at(&parent->parent_state->child_map, indexed);
    if (parent->parent_state->output.writer == child->l)
        parent->parent_state->output.writer = NULL;
    muxclientRemoveLocalHold(child);

    if (child->child_prev != NULL)
    {
        child->child_prev->child_next = child->child_next;
    }
    else
    {
        child->parent->child_next = child->child_next;
    }

    if (child->child_next != NULL)
    {
        child->child_next->child_prev = child->child_prev;
    }

    if (UNLIKELY(child->parent->children_count == 0))
    {
        LOGF("MuxClient: parent child-count underflow");
        abortProgramNow(1);
    }
    child->parent->children_count--;

    child->parent     = NULL;
    child->child_prev = NULL;
    child->child_next = NULL;
}

muxclient_lstate_t *muxclientFindChildByConnectionId(muxclient_lstate_t *parent, mux_cid_t cid)
{
    assert(parent != NULL && ! parent->is_child && parent->parent_state != NULL);
    muxclient_child_map_t_iter found = muxclient_child_map_t_find(&parent->parent_state->child_map, cid);
    return found.ref == muxclient_child_map_t_end(&parent->parent_state->child_map).ref ? NULL : found.ref->second;
}

bool muxclientCheckConnectionIsExhausted(muxclient_tstate_t *ts, muxclient_lstate_t *ls)
{
    assert(ls->is_child == false);

    if (ls->connection_id == kMuxCidMax)
    {
        LOGE("MuxClient: Connection exhausted, connection id reached maximum value: %u", kMuxCidMax);
        return true;
    }

    if (ls->children_count == kMuxCidMax)
    {
        LOGE("MuxClient: Connection exhausted, children count reached maximum value: %u", kMuxCidMax);
        return true; // Connection is exhausted
    }

    if ((ts->max_children != 0 && ls->children_count >= ts->max_children) ||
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

void muxclientForgetParentSelection(muxclient_tstate_t *ts, wid_t wid, line_t *parent_l)
{
    if (ts->concurrency_mode == kConcurrencyModeFixedConnectionsCount)
    {
        for (uint32_t i = 0; i < ts->fixed_connections_count; ++i)
        {
            line_t **slot = muxclientFixedParentSlot(ts, wid, i);
            if (*slot == parent_l)
            {
                *slot = NULL;
                return;
            }
        }
        return;
    }

    if (ts->worker_states[wid].unsatisfied_line == parent_l)
    {
        ts->worker_states[wid].unsatisfied_line = NULL;
    }
}

typedef struct muxclient_parent_stats_s
{
    uint32_t parent_write_paused;
    uint32_t peer_flow_paused;
    uint32_t child_read_paused;
    uint32_t child_write_paused;
    uint32_t children_close_pending;
} muxclient_parent_stats_t;

static void muxclientCollectParentStats(muxclient_lstate_t *parent_ls, muxclient_parent_stats_t *stats)
{
    memoryZero(stats, sizeof(*stats));

    for (muxclient_lstate_t *child_ls = parent_ls->child_next; child_ls != NULL; child_ls = child_ls->child_next)
    {
        if (muxChildSourcePaused(&child_ls->child_flow, true))
        {
            stats->child_read_paused++;
        }
        if (child_ls->child_flow.parent_write_paused)
        {
            stats->parent_write_paused++;
        }
        if (child_ls->child_flow.peer_flow_paused)
            stats->peer_flow_paused++;
        if (child_ls->paused)
        {
            stats->child_write_paused++;
        }
        if (child_ls->close_state == kMuxClientChildClosePeerDraining)
        {
            stats->children_close_pending++;
        }
    }
}

static void muxclientParentStatsLogTask(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts        = tunnelGetState(t);
    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
    {
        return;
    }

    muxclient_lstate_t *parent_ls = lineGetState(parent_l, t);

    if (! ts->log_main_line_stats || parent_ls->is_child)
    {
        return;
    }

    muxclient_parent_stats_t stats;
    muxclientCollectParentStats(parent_ls, &stats);

    mux_parent_output_t *output = &parent_ls->parent_state->output;
    const uint64_t       now_us = wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l)));
    LOGI("MuxClient: main line stats wid=%u children-count=%u wire-session-count=%u children-close-pending=%u "
         "childs-read-paused=%u childs-write-paused=%u "
         "parent-child-queue-charge=%zu parent-input-queue-charge=%zu "
         "parent-output-queued-bytes=%zu parent-output-queue-charge=%zu parent-output-queue-items=%zu "
         "parent-transport-paused=%s parent-sources-throttled=%s "
         "children-parent-write-paused=%u children-peer-flow-paused=%u "
         "parent-output-throttle-ms=%llu parent-output-last-throttle-ms=%llu "
         "parent-write-buffer-pause-threshold=%u parent-write-buffer-resume-threshold=%u parent-write-buffer-limit=%u "
         "flow-control=%s wire-version=%u selector-source=%s adaptive-window=%s node=%s",
         (unsigned int) lineGetWID(parent_l),
         parent_ls->children_count,
         parent_ls->parent_state->credit ? muxCreditCount(parent_ls->parent_state->credit) : parent_ls->children_count,
         stats.children_close_pending,
         stats.child_read_paused,
         stats.child_write_paused,
         bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
         splicestreamCharge(parent_ls->parent_state->read_stream),
         (size_t) bufferqueueGetLength(&output->pending),
         output->charge,
         (size_t) bufferqueueGetEntryCount(&output->pending),
         boolToYesNo(output->transport_paused),
         boolToYesNo(output->sources_throttled),
         stats.parent_write_paused,
         stats.peer_flow_paused,
         (unsigned long long) muxParentOutputThrottleMS(output, now_us),
         (unsigned long long) (output->last_throttle_us / 1000),
         ts->parent_write_pause_threshold,
         ts->parent_write_resume_threshold,
         ts->parent_write_limit,
         muxFlowControlName(ts->flow_control),
         (unsigned) ts->flow_control,
         muxSelectorSourceName(ts->selector_source),
         boolToYesNo(ts->adaptive_window),
         muxNodeLabel(tunnelGetNode(t)));
    muxPressureStats(&parent_ls->parent_state->pressure);

    if (! parent_ls->parent_finishing)
    {
        /* Optional statistics sampling is intentionally lossy under pressure. */
        const line_task_submit_result_e result =
            lineScheduleDelayedTask(parent_l, muxclientParentStatsLogTask, kMuxMainLineStatsLogIntervalMs, t, NULL);
        discard result;
    }
}

void muxclientScheduleParentStatsLog(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
    {
        return;
    }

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

void muxclientUnregisterParent(muxclient_tstate_t *ts, muxclient_lstate_t *ls)
{
    muxclient_worker_state_t *worker = &ts->worker_states[lineGetWID(ls->l)];
    muxclient_parent_state_t *state  = ls->parent_state;
    assert(state->owned);
    muxclientDisarmKeepalive(ls);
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
    parent_ls->parent_state->selection_slot = selection_slot;
    muxclientRegisterParent(ts, parent_ls);
    assert(*selection_slot == NULL);
    *selection_slot = parent_l;

    /* Selection runs in child Init. The fresh carrier's Init queues on
     * another line and the credit pump waits behind that Init. */
    tunnelNextUpStreamInit(t, parent_l);
    if (parent_ls->parent_state->credit != NULL)
        muxCreditStart(parent_ls->parent_state->credit);
    muxclientScheduleParentStatsLog(t, parent_l);
}

void muxclientCloseIdleExhaustedParentLine(tunnel_t *t, muxclient_tstate_t *ts, wid_t wid, line_t *parent_l,
                                           muxclient_lstate_t *parent_ls)
{
    assert(parent_ls->is_child == false);
    assert(parent_ls->children_count == 0);

    if (parent_ls->parent_state->stall_retired)
    {
        /* A watchdog-expired idle parent must not wait for paused final output. */
        muxclientHandleParentLoss(t, parent_l, true);
        return;
    }
    muxclientForgetParentSelection(ts, wid, parent_l);
    parent_ls->selection_retired = true;
    muxclientDisarmKeepalive(parent_ls);
    // A final local Finish can leave a wire session waiting for progress or DONE.
    if (parent_ls->parent_state->credit != NULL && muxCreditCount(parent_ls->parent_state->credit) != 0)
        return;
    mux_parent_output_t *output  = &parent_ls->parent_state->output;
    if (muxParentOutputBusy(output) || output->notifying || bufferqueueGetEntryCount(&output->pending) != 0)
    {
        return;
    }
    muxclientHandleParentLoss(t, parent_l, true);
}

void muxclientRetireUnresponsiveParent(tunnel_t *t, muxclient_tstate_t *ts, wid_t wid, line_t **slot)
{
    if (*slot == NULL || muxclientAdmissionClosedOnWorker(&ts->worker_states[wid]))
        return;
    muxclient_lstate_t       *parent = lineGetState(*slot, t);
    muxclient_worker_state_t *worker = &ts->worker_states[wid];
    const uint64_t age = muxclientUnansweredPingMS(ts, parent->parent_state, wloopNowMonotonicMS(getWorkerLoop(wid)));
    if (parent->parent_finishing || ! ts->keepalive || age < ts->pong_timeout_ms)
        return;
    if (parent->children_count == 0 &&
        (parent->parent_state->credit == NULL || muxCreditCount(parent->parent_state->credit) == 0))
    {
        LOGW("MuxClient: closing idle parent after missing Pong wid=%u unanswered-ms=%llu",
             (unsigned int) wid,
             (unsigned long long) age);
        muxclientHandleParentLoss(t, *slot, true);
    }
    else
    {
        const uint32_t limit =
            ts->concurrency_mode == kConcurrencyModeFixedConnectionsCount ? ts->fixed_connections_count : 1;
        if (worker->stall_retired_parents >= limit)
            return;
        LOGW("MuxClient: retiring parent after missing Pong wid=%u children=%u unanswered-ms=%llu",
             (unsigned int) wid,
             parent->children_count,
             (unsigned long long) age);
        parent->selection_retired           = true;
        muxclientDisarmKeepalive(parent);
        parent->parent_state->stall_retired = true;
        ++worker->stall_retired_parents;
        *slot = NULL;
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
    if (muxclientAdmissionClosedOnWorker(worker))
        return NULL;
    if (UNLIKELY(++worker->next_child_key == 0))
    {
        LOGF("MuxClient: child selection identity exhausted");
        abortProgramNow(1);
    }
    const uint64_t child_key = worker->next_child_key;

    for (uint32_t i = 0; i < ts->fixed_connections_count; ++i)
    {
        line_t **slot = muxclientFixedParentSlot(ts, wid, i);
        muxclientRetireUnresponsiveParent(t, ts, wid, slot);

        // A budget can fit fewer parents than there are fixed slots.
        // Keep existing candidates eligible when this slot cannot be filled.
        if (*slot == NULL)
            muxclientCreateParentLine(t, wid, slot);
    }
    if (muxclientAdmissionClosedOnWorker(worker))
        return NULL;

    const uint64_t now          = wloopNowMonotonicMS(getWorkerLoop(wid));
    line_t        *best         = NULL;
    uint64_t       best_score   = 0;
    uint64_t       best_id      = 0;
    bool           best_suspect = true;

    for (uint32_t i = 0; i < ts->fixed_connections_count; ++i)
    {
        line_t *parent_l = *muxclientFixedParentSlot(ts, wid, i);
        if (parent_l == NULL || ! lineCanStartWork(parent_l, t))
            continue;

        muxclient_lstate_t *parent_ls = lineGetState(parent_l, t);
        assert(parent_ls->is_child == false);

        if (parent_ls->parent_finishing || parent_ls->selection_retired ||
            muxclientCheckConnectionIsExhausted(ts, parent_ls))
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

    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[wid]))
        return NULL;
    muxclientRetireUnresponsiveParent(t, ts, wid, &ts->worker_states[wid].unsatisfied_line);
    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[wid]))
        return NULL;

    line_t *candidate_parent_l = ts->worker_states[wid].unsatisfied_line;
    if (candidate_parent_l != NULL)
    {
        muxclient_lstate_t *candidate_parent_ls = lineGetState(candidate_parent_l, t);
        if (muxclientCheckConnectionIsExhausted(ts, candidate_parent_ls))
        {
            if (candidate_parent_ls->children_count == 0)
            {
                muxclientCloseIdleExhaustedParentLine(t, ts, wid, candidate_parent_l, candidate_parent_ls);
            }
            else
            {
                candidate_parent_ls->selection_retired = true;
                muxclientDisarmKeepalive(candidate_parent_ls);
                ts->worker_states[wid].unsatisfied_line = NULL;
            }
        }
    }

    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[wid]))
        return NULL;

    if (ts->worker_states[wid].unsatisfied_line == NULL)
        muxclientCreateParentLine(t, wid, &ts->worker_states[wid].unsatisfied_line);

    return ts->worker_states[wid].unsatisfied_line;
}

void muxclientReleaseChild(tunnel_t *t, line_t *child_l)
{
    muxclient_lstate_t *child = lineGetState(child_l, t);
    assert(child->is_child && child->parent == NULL);
    muxclientLinestateDestroy(child);
}

/* The session and its queues may already belong to a surviving parent.
 * A queued local close leaves the unlinked slot for Finish to claim. */
static void muxclientRetireChild(tunnel_t *t, line_t *child_l, bool local)
{
    muxclient_lstate_t *child = lineGetState(child_l, t);
    muxclientCancelDeferredChild(t, child);
    child->close_state = kMuxClientChildCloseLocalPending;
    if (local)
        tunnelCloseFrom(t, child_l, muxclientReleaseChild);
    else
        muxclientReleaseChild(t, child_l);
}

static void muxclientCloseChildKeepParentImpl(tunnel_t *t, muxclient_tstate_t *ts, line_t *parent_l,
                                              muxclient_lstate_t *parent_ls, muxclient_lstate_t *child_ls,
                                              bool notify_child_prev)
{
    const wid_t     wid            = lineGetWID(parent_l);
    line_t         *child_l        = child_ls->l;
    const mux_cid_t cid            = child_ls->connection_id;
    const bool      open_submitted = child_ls->open_frame_submitted;
    const bool      notify_peer    = child_ls->close_state == kMuxClientChildCloseOpen;

    if (parent_ls->parent_state->credit != NULL)
        muxCreditDetach(parent_ls->parent_state->credit, cid, notify_child_prev);
    muxclientLeaveConnection(child_ls);
    muxclientReleaseParentInputForChildClose(parent_ls, child_ls);
    if (notify_child_prev && (parent_ls->parent_state->child_close_depth > 1 || child_ls->deferred_close.line != NULL))
    {
        child_ls->close_state = kMuxClientChildCloseLocalPending;
        muxclientDeferChild(t, child_ls);
    }
    else
    {
        muxclientRetireChild(t, child_l, notify_child_prev);
    }

    if (! muxclientParentActive(t, parent_l))
        return;
    if (parent_ls->parent_state->credit != NULL)
    {
        muxCreditPump(parent_ls->parent_state->credit);
        return;
    }
    // A peer-close drain owes no second Close to the same peer.
    if (notify_peer && ! muxclientReactiveSendClose(t, parent_l, cid, open_submitted))
        return;

    if (muxclientParentShouldCloseWhenIdle(ts, parent_ls) && parent_ls->children_count == 0)
        muxclientCloseIdleExhaustedParentLine(t, ts, wid, parent_l, parent_ls);
}

void muxclientCloseChildKeepParent(tunnel_t *t, muxclient_tstate_t *ts, line_t *parent_l, muxclient_lstate_t *parent_ls,
                                   muxclient_lstate_t *child_ls, bool notify_child_prev)
{
    lineRef(parent_l);
    ++parent_ls->parent_state->child_close_depth;
    muxclientCloseChildKeepParentImpl(t, ts, parent_l, parent_ls, child_ls, notify_child_prev);
    if (lineIsAlive(parent_l) && parent_ls->parent_state != NULL)
        --parent_ls->parent_state->child_close_depth;
    lineUnref(parent_l);
}

void muxclientReleaseParentInputForChildClose(muxclient_lstate_t *parent_ls, muxclient_lstate_t *child_ls)
{
    assert(child_ls->pending_child_data.budget == &parent_ls->parent_state->child_queue_budget);
    discard parent_ls;
    bufferqueueDestroy(&child_ls->pending_child_data);
}

static void muxclientSyncChildSourceNow(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    muxChildFlowSync(t,
                     child->l,
                     &child->child_flow,
                     child->close_state == kMuxClientChildCloseOpen,
                     muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child->l)]),
                     kMuxChildrenTowardPrev);
}

static void muxclientSyncChildSource(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    if (child->deferred_close.line != NULL || child->close_state == kMuxClientChildCloseParentGonePending ||
        child->close_state == kMuxClientChildCloseLocalPending)
        return;
    const bool quiescing = muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child->l)]);
    const bool open      = child->close_state == kMuxClientChildCloseOpen;
    if (! quiescing && ! child->child_flow.source_starting && child->parent != NULL &&
        child->parent->parent_state->child_close_depth != 0)
    {
        if (muxChildSourcePaused(&child->child_flow, open) != child->child_flow.source_pause_notified)
            muxclientDeferChild(t, child);
        return;
    }
    muxclientSyncChildSourceNow(t, child);
}

/* The decoder, writer or output pump already pins the parent through
 * pressure fanout. Recheck the association before continuing. */
bool muxclientPauseChildSource(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child, bool peer_flow,
                               bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = true;
    if (parent_write && child->parent != NULL && child->close_state == kMuxClientChildCloseOpen)
        muxclientAddLocalHold(child);
    muxclientSyncChildSource(t, child);
    return muxclientOutputParent(t, parent_l) != NULL;
}

bool muxclientResumeChildSource(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child, bool peer_flow,
                                bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = false;
    if (parent_write)
        muxclientRemoveLocalHold(child);
    /* Peer Resume may arrive before aggregate fanout reaches this child. */
    if (child->parent != NULL && child->close_state == kMuxClientChildCloseOpen &&
        child->parent->parent_state->output.sources_throttled)
        muxclientAddLocalHold(child);
    muxclientSyncChildSource(t, child);
    return muxclientOutputParent(t, parent_l) != NULL;
}

void muxclientChildSourceStarted(void *userdata)
{
    muxclient_lstate_t *child    = userdata;
    tunnel_t           *t        = child->t;
    line_t             *child_l  = child->l;
    line_t             *parent_l = child->parent ? child->parent->l : NULL;
    if (parent_l != NULL)
    {
        lineRef(parent_l);
        /* A carrier Resume from Est may have scheduled the same pump.
         * Take over a ready carrier turn before publishing the initial
         * latch. A release waiting for another child keeps its place. */
        mux_parent_output_t *output = &child->parent->parent_state->output;
        if (output->wake.companion == NULL && tunnelDispatchCanStartBatch(parent_l))
            tunnelCancelFeedback(&output->wake);
        muxclientDrainParentOutput(t, parent_l);
    }
    if (lineCanStartWork(child_l, t))
    {
        child->child_flow.source_starting = false;
        if (child->close_state != kMuxClientChildCloseOpen)
            muxclientSyncChildSourceNow(t, child); // Even a deferred loss prevents initial reads.
        else if (parent_l != NULL && muxclientParentActive(t, parent_l) && child->parent == lineGetState(parent_l, t))
        {
            if (child->parent->parent_state->output.sources_throttled)
                muxclientAddLocalHold(child);
            else if (muxclientLocalReleaseReady(t, parent_l))
                muxclientRemoveLocalHold(child);
            muxclientSyncChildSourceNow(t, child);
        }
    }
    if (parent_l != NULL)
    {
        muxclientDrainParentOutput(t, parent_l);
        lineUnref(parent_l);
    }
}

static void muxclientLeaveBlockedQuota(muxclient_worker_state_t *worker, size_t charge)
{
    if (UNLIKELY(worker->blocked_child_count == 0 || worker->blocked_child_charge < charge))
    {
        LOGF("MuxClient: invalid blocked child removal");
        abortProgramNow(1);
    }
    --worker->blocked_child_count;
    worker->blocked_child_charge -= charge;
}

static void muxclientUnregisterDetachedChild(muxclient_worker_state_t *worker, wid_t wid)
{
    if (UNLIKELY(worker->detached_child_count == 0))
    {
        LOGF("MuxClient: invalid detached child removal on worker %d", (int) wid);
        abortProgramNow(1);
    }
    --worker->detached_child_count;
}

static void muxclientRemoveDetachedChild(muxclient_tstate_t *ts, line_t *child_l, muxclient_lstate_t *child)
{
    const wid_t               wid    = lineGetWID(child_l);
    muxclient_worker_state_t *worker = &ts->worker_states[wid];
    assert(lineIsOnCurrentWorker(child_l) && child->parent == NULL);
    if (child->pending_child_data.budget == &worker->detached_queue_budget)
    {
        if (child->paused)
            muxclientLeaveBlockedQuota(worker, bufferqueueGetCharge(&child->pending_child_data));
        muxclientUnregisterDetachedChild(worker, wid);
    }
    muxDetachedQueueDestroy(&ts->memory_budget, &child->pending_child_data);
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&worker->detached_queue_budget);
    if (UNLIKELY(worker->detached_child_count == 0 && (usage.bytes != 0 || usage.charge != 0)))
    {
        LOGF("MuxClient: detached queue charge remained without a child on worker %d", (int) wid);
        abortProgramNow(1);
    }
}

/* A writable child enters the detached registry before its first Payload, but
 * only a paused child reserves quota. Its queue cannot change until Resume. */
void muxclientSetDetachedPaused(tunnel_t *t, muxclient_lstate_t *child, bool paused)
{
    const wid_t         wid = lineGetWID(child->l);
    muxclient_tstate_t *ts  = tunnelGetState(t);
    if (UNLIKELY(wid >= ts->workers_count))
    {
        LOGF("MuxClient: detached child on invalid worker %d", (int) wid);
        abortProgramNow(1);
    }
    muxclient_worker_state_t *worker = &ts->worker_states[wid];
    buffer_queue_t           *queue  = &child->pending_child_data;
    assert(lineIsOnCurrentWorker(child->l) && child->parent == NULL);
    assert(child->close_state == kMuxClientChildCloseParentGonePending ||
           child->close_state == kMuxClientChildCloseParentGoneDraining);
    const bool   dispatching = child->close_state == kMuxClientChildCloseParentGoneDraining;
    const bool   registered  = queue->budget == &worker->detached_queue_budget;
    const bool   was_blocked = registered && child->paused;
    const size_t charge      = bufferqueueGetCharge(queue);
    if (paused && ! was_blocked)
    {
        if ((ts->detached_child_limit != 0 &&
             muxQueueChargeWouldReachLimit(worker->blocked_child_count, 1, ts->detached_child_limit)) ||
            (ts->detached_buffer_limit != 0 &&
             muxQueueChargeWouldReachLimit(worker->blocked_child_charge, charge, ts->detached_buffer_limit)))
        {
            LOGW("MuxClient: aborting detached child cid %u at worker backlog limit "
                 "(child-retained-charge=%zu blocked-children=%u blocked-charge=%zu child-limit=%u charge-limit=%u)",
                 (unsigned int) child->connection_id,
                 charge,
                 worker->blocked_child_count,
                 worker->blocked_child_charge,
                 ts->detached_child_limit,
                 ts->detached_buffer_limit);
            muxclientRemoveDetachedChild(ts, child->l, child);
            child->close_state = kMuxClientChildCloseLocalPending;
            if (dispatching)
                muxclientDeferChild(t, child);
            return;
        }
        if (UNLIKELY(worker->blocked_child_count == UINT32_MAX || charge > SIZE_MAX - worker->blocked_child_charge))
        {
            LOGF("MuxClient: blocked child accounting overflow on worker %d", (int) wid);
            abortProgramNow(1);
        }
        ++worker->blocked_child_count;
        worker->blocked_child_charge += charge;
    }
    else if (! paused && was_blocked)
        muxclientLeaveBlockedQuota(worker, charge);
    child->paused = paused;
    buffer_budget_t *budget =
        paused || dispatching ? &worker->detached_queue_budget : &worker->pending_loss_queue_budget;
    if (queue->budget == budget)
        return;
    if (registered)
        muxclientUnregisterDetachedChild(worker, wid);
    else if (budget == &worker->detached_queue_budget)
    {
        if (UNLIKELY(worker->detached_child_count == UINT32_MAX))
        {
            LOGF("MuxClient: detached child-count accounting overflow on worker %d", (int) wid);
            abortProgramNow(1);
        }
        ++worker->detached_child_count;
    }
    if (UNLIKELY(! bufferqueueTryRebindBudget(queue, budget)))
    {
        LOGF("MuxClient: detached retained queue-budget accounting overflow on worker %d", (int) wid);
        abortProgramNow(1);
    }
}

muxclient_child_drain_result_t muxclientDrainDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    assert(lineIsOnCurrentWorker(child_l));
    assert(child_ls->close_state == kMuxClientChildCloseParentGoneDraining);
    assert(child_ls->parent == NULL);

    if (child_ls->paused || muxclientWaitForChildFeedback(t, child_ls))
        return kMuxClientChildDrainBlocked;
    while (bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = muxDetachedQueuePop(&ts->memory_budget, &child_ls->pending_child_data);

        // A nonempty drain runs only in the deferred child callback.
        // Reverse Finish and pressure wait for the captured batch to return.
        tunnelPrevDownStreamPayload(t, child_l, buf);
        if (muxclientWaitForChildFeedback(t, child_ls))
            return kMuxClientChildDrainBlocked;
    }

    return kMuxClientChildDrainReadyToFinish;
}

void muxclientFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls)
{
    assert(child_ls->close_state == kMuxClientChildCloseParentGoneDraining);
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxclientAbortDetachedChild(t, child_l, child_ls, true);
}

void muxclientAbortDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, bool notify_child_prev)
{
    muxclientRemoveDetachedChild(tunnelGetState(t), child_l, child_ls);
    muxclientRetireChild(t, child_l, notify_child_prev);
}

void muxclientFinishPendingChild(tunnel_t *t, muxclient_lstate_t *child_ls, bool notify_child_prev)
{
    assert(child_ls->close_state == kMuxClientChildCloseParentGonePending ||
           child_ls->close_state == kMuxClientChildCloseLocalPending);
    assert(child_ls->parent == NULL);
    line_t *child_l = child_ls->l;
    muxclientAbortDetachedChild(t, child_l, child_ls, notify_child_prev);
}

static bool muxclientFinalizeAttachedPeerClose(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts,
                                               muxclient_lstate_t *parent_ls, muxclient_lstate_t *child_ls)
{
    line_t *child_l = child_ls->l;

    assert(child_ls->close_state == kMuxClientChildClosePeerDraining);
    assert(child_ls->parent == parent_ls);
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxclientLeaveConnection(child_ls);
    muxclientReleaseParentInputForChildClose(parent_ls, child_ls);
    muxclientRetireChild(t, child_l, true);

    if (! muxclientParentActive(t, parent_l))
        return false;

    if (muxclientParentShouldCloseWhenIdle(ts, parent_ls) && parent_ls->children_count == 0)
    {
        muxclientCloseIdleExhaustedParentLine(t, ts, lineGetWID(parent_l), parent_l, parent_ls);
        return false;
    }

    return true;
}

bool muxclientAdvancePeerClose(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                               muxclient_lstate_t *child_ls)
{
    assert(child_ls->close_state == kMuxClientChildClosePeerDraining);
    if (child_ls->deferred_close.line != NULL)
        return true;
    if (parent_ls->parent_state->child_close_depth != 0)
    {
        muxclientDeferChild(t, child_ls);
        return true;
    }

    lineRef(parent_l);
    ++parent_ls->parent_state->child_close_depth;
    line_t                              *child_l = child_ls->l;
    const muxclient_child_drain_result_t result =
        muxclientDrainAttachedChild(t, parent_l, parent_ls, child_l, child_ls);
    bool parent_alive = muxclientOutputParent(t, parent_l) != NULL;
    if (result == kMuxClientChildDrainReadyToFinish)
        parent_alive = muxclientFinalizeAttachedPeerClose(t, parent_l, ts, parent_ls, child_ls);
    else if (result == kMuxClientChildDrainBlocked)
    {
        // This is the child whose Close is being processed, so publish its own hold now.
        muxclientSyncChildSourceNow(t, child_ls);
        parent_alive = muxclientOutputParent(t, parent_l) != NULL;
    }

    if (lineIsAlive(parent_l) && parent_ls->parent_state != NULL)
        --parent_ls->parent_state->child_close_depth;
    lineUnref(parent_l);
    return parent_alive;
}

bool muxclientBeginPeerCloseDrain(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                                  muxclient_lstate_t *child_ls)
{
    assert(child_ls->close_state == kMuxClientChildCloseOpen);
    muxclientRemoveLocalHold(child_ls);
    child_ls->close_state = kMuxClientChildClosePeerDraining;
    return muxclientAdvancePeerClose(t, parent_l, ts, parent_ls, child_ls);
}

static void muxclientDeliverDeferredChild(tunnel_t *t, line_t *child_l, bool stopping)
{
    muxclient_tstate_t       *ts       = tunnelGetState(t);
    muxclient_lstate_t       *child_ls = lineGetState(child_l, t);
    const wid_t               wid      = lineGetWID(child_l);
    muxclient_worker_state_t *worker   = &ts->worker_states[wid];

    assert(child_ls->is_child);
    if (child_ls->close_state == kMuxClientChildCloseLocalPending)
    {
        muxclientFinishPendingChild(t, child_ls, true);
        return;
    }
    if (child_ls->close_state != kMuxClientChildCloseOpen)
        child_ls->child_flow.source_starting = false;
    if (child_ls->close_state == kMuxClientChildClosePeerDraining)
    {
        if (! stopping && ! muxclientAdmissionClosedOnWorker(worker))
        {
            muxclient_lstate_t *parent_ls = child_ls->parent;
            discard             muxclientAdvancePeerClose(t, parent_ls->l, ts, parent_ls, child_ls);
        }
        return;
    }
    if (child_ls->close_state == kMuxClientChildCloseOpen)
    {
        if (stopping || muxclientAdmissionClosedOnWorker(worker))
            return;
        muxclient_lstate_t *parent   = child_ls->parent;
        line_t             *parent_l = parent->l;
        muxclientSyncChildSource(t, child_ls);
        if (muxclientParentActive(t, parent_l) && child_ls->deferred_close.line == NULL)
        {
            if (parent->parent_state->credit != NULL)
                muxCreditPump(parent->parent_state->credit);
            else if (! child_ls->paused)
                muxclientReactiveResumeInput(t, child_ls);
            else if (child_ls->opening_pause_pending && ! child_ls->flow_paused_sent)
                muxclientReconcileOpeningPause(t, child_ls);
        }
        return;
    }

    assert(child_ls->close_state == kMuxClientChildCloseParentGonePending ||
           child_ls->close_state == kMuxClientChildCloseParentGoneDraining);
    if (stopping || muxclientAdmissionClosedOnWorker(worker))
    {
        muxclientAbortDetachedChild(t, child_l, child_ls, true);
        return;
    }
    if (child_ls->close_state == kMuxClientChildCloseParentGonePending)
    {
        child_ls->close_state = kMuxClientChildCloseParentGoneDraining;
        muxclientSetDetachedPaused(t, child_ls, child_ls->paused);
    }
    const muxclient_child_drain_result_t result = muxclientDrainDetachedChild(t, child_l, child_ls);
    if (result == kMuxClientChildDrainReadyToFinish)
    {
        muxclientFinalizeDetachedChild(t, child_l, child_ls);
        return;
    }
    assert(result == kMuxClientChildDrainBlocked);
    muxclientSyncChildSource(t, child_ls);
}

static void muxclientReleaseParent(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t       *ts        = tunnelGetState(t);
    muxclient_lstate_t       *parent_ls = lineGetState(parent_l, t);
    const wid_t               wid       = lineGetWID(parent_l);
    muxclient_worker_state_t *worker    = &ts->worker_states[wid];
    assert(lineIsOnCurrentWorker(parent_l));
    assert(parent_ls->parent_state != NULL);
    parent_ls->parent_finishing = true;
    muxclientForgetParentSelection(ts, wid, parent_l);
    if (parent_ls->parent_state->owned)
        muxclientUnregisterParent(ts, parent_ls);

    const uint32_t children = parent_ls->children_count;
    const bool     defer    = children > 1 || parent_ls->parent_state->child_close_depth != 0 ||
                       parent_ls->parent_state->defer_children ||
                       (children == 1 && parent_ls->child_next->deferred_close.line != NULL);
    line_t *immediate_child = NULL;

    discard muxMemoryDetachQueues(
        &ts->memory_budget, &parent_ls->parent_state->memory_charge, &parent_ls->parent_state->child_queue_budget);
    /* Stage every sibling before the first callback. A child can finish at
     * the adjacent tunnel while waiting; its pending association is cancelable. */
    while (parent_ls->child_next != NULL)
    {
        muxclient_lstate_t *child_ls = parent_ls->child_next;
        line_t             *child_l  = child_ls->l;
        assert(child_ls->close_state == kMuxClientChildCloseOpen ||
               child_ls->close_state == kMuxClientChildClosePeerDraining);

        muxclientCancelDeferredChild(t, child_ls);
        muxclientLeaveConnection(child_ls);
        child_ls->close_state = kMuxClientChildCloseParentGonePending;
        muxclientSetDetachedPaused(t, child_ls, child_ls->paused);
        if (defer)
        {
            muxDeferredCloseAdd(&worker->deferred_closes, &child_ls->deferred_close, child_l);
        }
        else
        {
            assert(immediate_child == NULL);
            lineRef(child_l);
            immediate_child = child_l;
        }
    }
    if (defer && children != 0)
        muxDeferredClosesSchedule(&worker->deferred_closes, t, wid, muxclientDeliverDeferredChild);

    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget);
    if (UNLIKELY(parent_ls->children_count != 0 || usage.bytes != 0 || usage.charge != 0))
    {
        LOGF("MuxClient: parent-loss transfer left attached child state behind");
        abortProgramNow(1);
    }

    muxclientLinestateDestroy(parent_ls);

    if (immediate_child != NULL)
    {
        if (lineCanStartWork(immediate_child, t))
        {
            muxclient_lstate_t *child_ls = lineGetState(immediate_child, t);
            if (child_ls->close_state == kMuxClientChildCloseParentGonePending ||
                child_ls->close_state == kMuxClientChildCloseLocalPending)
                muxclientDeliverDeferredChild(t, immediate_child, muxclientAdmissionClosedOnWorker(worker));
        }
        lineUnref(immediate_child);
    }
}

void muxclientHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_next)
{
    if (! notify_parent_next)
    {
        muxclient_lstate_t *carrier = lineGetState(parent_l, t);
        carrier->parent_finishing   = true;
        if (carrier->parent_state->credit)
            muxCreditFinishInput(carrier->parent_state->credit);
        muxclientReleaseParent(t, parent_l);
        return;
    }
    /* Stop selection immediately, including when a child initiated the
     * request. The owner inventory and budgets survive until cleanup. */
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (parent->parent_state->child_close_depth)
        parent->parent_state->defer_children = true;
    parent->parent_finishing = true;
    muxclientForgetParentSelection(tunnelGetState(t), lineGetWID(parent_l), parent_l);
    muxclientDisarmKeepalive(parent);
    tunnelCloseFrom(t, parent_l, muxclientReleaseParent);
}

void muxclientDrainParentOutput(tunnel_t *t, line_t *parent_l)
{
    if (! muxclientParentActive(t, parent_l))
        return;
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (muxParentOutputBusy(&parent->parent_state->output))
        return;
    if (parent->parent_state->credit != NULL)
    {
        muxCreditPump(parent->parent_state->credit);
        return;
    }
    muxclientReactiveDrain(t, parent_l, parent);
}
