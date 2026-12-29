#include "MuxClient/parent.h"

#include "loggers/network_logger.h"
#include "tunnel_progress.h"

static void muxclientDeliverDeferredChild(tunnel_t *t, line_t *child_l, bool stopping);

void muxclientDeferChild(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_tstate_t    *ts     = tunnelGetState(t);
    const wid_t            wid    = lineGetWID(child->l);
    mux_deferred_closes_t *closes = &ts->worker_states[wid].deferred_closes;
    muxDeferredCloseAdd(closes, &child->deferred_close, child->l);
    muxDeferredClosesSchedule(closes, t, wid, muxclientDeliverDeferredChild);
}

static void muxclientCancelDeferredChild(tunnel_t *t, muxclient_lstate_t *child)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    muxDeferredCloseRemove(&ts->worker_states[lineGetWID(child->l)].deferred_closes, &child->deferred_close);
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

    if ((ts->limits.max_children != 0 && ls->children_count >= ts->limits.max_children) ||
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
        if (muxChildSourcePaused(&child_ls->child_flow, true) ||
            tunnelInputAwaitingResume(child_ls->t, child_ls->l, true))
        {
            stats->child_read_paused++;
        }
        if (child_ls->child_flow.parent_write_paused)
        {
            stats->parent_write_paused++;
        }
        if (child_ls->child_flow.peer_flow_paused)
            stats->peer_flow_paused++;
        if (tunnelConsumerPaused(child_ls->t, child_ls->l, false))
        {
            stats->child_write_paused++;
        }
        if (child_ls->close_state == kMuxChildClosePeerDraining)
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
         muxChildQueueUsage(parent_ls->parent_state).charge,
         parent_ls->parent_state->credit ? muxCreditAssemblyCharge(parent_ls->parent_state->credit)
                                         : parent_ls->parent_state->assembly_charge,
         (size_t) muxOutputBytes(output),
         muxOutputCharge(output),
         (size_t) muxOutputCount(output),
         boolToYesNo(tunnelConsumerPaused(t, parent_l, true)),
         boolToYesNo(output->sources_throttled),
         stats.parent_write_paused,
         stats.peer_flow_paused,
         (unsigned long long) muxParentOutputThrottleMS(output, now_us),
         (unsigned long long) (output->last_throttle_us / 1000),
         ts->limits.parent_write_pause_threshold,
         ts->limits.parent_write_resume_threshold,
         ts->limits.parent_write_limit,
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
    if (parent_ls->parent_finishing)
    {
        tunnelFailLine(t, parent_l);
        return;
    }
    assert(*selection_slot == NULL);
    *selection_slot = parent_l;

    /* Selection runs in child Init. The fresh carrier's Init queues on
     * another line and the credit pump waits behind that Init. */
    tunnelNextUpstreamInit(t, parent_l);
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
    // A capacity stall can outlive the last writer. Retire an exhausted
    // carrier once it owes neither a frame nor a delivery.
    if (! muxOutputCount(output))
        tunnelCancelNotify(t, parent_l, true, kNotifyWritable);
    if (muxParentOutputBusy(output) || muxOutputCount(output) != 0)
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
    if (! muxParentActive(t, *slot))
    {
        // EOF can leave the endpoint attached while earlier input drains.
        // Retire selection now without shortening that ordered close.
        parent->selection_retired = true;
        muxclientDisarmKeepalive(parent);
        *slot = NULL;
        return;
    }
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
        if (parent_l == NULL || ! muxParentActive(t, parent_l))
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

void muxclientSyncChildSource(tunnel_t *t, muxclient_lstate_t *child)
{
    if (child->binding)
    {
        muxReactiveSyncSource(child);
        return;
    }
    muxclient_tstate_t *ts = tunnelGetState(t);
    muxChildFlowSync(t,
                     child->l,
                     &child->child_flow,
                     child->close_state == kMuxChildCloseOpen,
                     muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child->l)]),
                     kMuxChildrenTowardPrev);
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
    if (child->packed.budget == &worker->detached_queue_budget)
    {
        if (child->detached_blocked)
            muxclientLeaveBlockedQuota(worker, bufferqueueGetCharge(&child->packed));
        muxclientUnregisterDetachedChild(worker, wid);
    }
    muxDetachedQueueDestroy(&ts->memory_budget, &child->packed);
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&worker->detached_queue_budget);
    if (UNLIKELY(worker->detached_child_count == 0 && (usage.bytes != 0 || usage.charge != 0)))
    {
        LOGF("MuxClient: detached queue charge remained without a child on worker %d", (int) wid);
        abortProgramNow(1);
    }
}

/* A writable child enters the detached registry before its first Payload, but
 * only a paused child reserves quota. Its queue cannot change until the hold clears. */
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
    buffer_queue_t           *queue  = &child->packed;
    assert(lineIsOnCurrentWorker(child->l) && child->parent == NULL);
    assert(child->close_state == kMuxChildCloseParentGonePending ||
           child->close_state == kMuxChildCloseParentGoneDraining);
    const bool   dispatching = child->close_state == kMuxChildCloseParentGoneDraining;
    const bool   registered  = queue->budget == &worker->detached_queue_budget;
    const bool   was_blocked = registered && child->detached_blocked;
    const size_t charge      = bufferqueueGetCharge(queue);
    if (paused && ! was_blocked)
    {
        if ((ts->limits.detached_child_limit != 0 &&
             muxQueueChargeWouldReachLimit(worker->blocked_child_count, 1, ts->limits.detached_child_limit)) ||
            (ts->limits.detached_buffer_limit != 0 &&
             muxQueueChargeWouldReachLimit(worker->blocked_child_charge, charge, ts->limits.detached_buffer_limit)))
        {
            LOGW("MuxClient: aborting detached child cid %u at worker backlog limit "
                 "(child-retained-charge=%zu blocked-children=%u blocked-charge=%zu child-limit=%u charge-limit=%u)",
                 (unsigned int) child->connection_id,
                 charge,
                 worker->blocked_child_count,
                 worker->blocked_child_charge,
                 ts->limits.detached_child_limit,
                 ts->limits.detached_buffer_limit);
            muxclientRemoveDetachedChild(ts, child->l, child);
            child->close_state = kMuxChildCloseLocalPending;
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
    child->detached_blocked = paused;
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

static void muxclientDeliverDeferredChild(tunnel_t *t, line_t *child_l, bool stopping)
{
    muxclient_tstate_t *ts    = tunnelGetState(t);
    muxclient_lstate_t *child = lineGetState(child_l, t);
    if (! muxBeginCreditDrain(child, stopping))
        return;
    if (child->close_state == kMuxChildCloseParentGonePending)
    {
        child->close_state = kMuxChildCloseParentGoneDraining;
        muxclientSetDetachedPaused(t, child, child->detached_blocked);
    }
    if (muxDrainPacked(child, &ts->memory_budget) == kMuxChildDrainReadyToFinish)
    {
        tunnelCloseFrom(t, child_l);
        return;
    }
    muxclientSyncChildSource(t, child);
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

    if (! parent_ls->parent_state->credit)
    {
        muxReactiveDetachParent(parent_ls);
        muxclientLinestateDestroy(parent_ls);
        return;
    }
    const bool defer           = parent_ls->children_count > 1;
    line_t    *immediate_child = NULL;

    discard muxMemoryDetachQueues(
        &ts->memory_budget, &parent_ls->parent_state->memory_charge, &parent_ls->parent_state->packed_budget);
    /* Stage every sibling before the first callback. A child can finish at
     * the adjacent tunnel while waiting; its pending association is cancelable. */
    while (parent_ls->child_next != NULL)
    {
        muxclient_lstate_t *child_ls = parent_ls->child_next;
        line_t             *child_l  = child_ls->l;
        if (muxDetachCreditChild(child_ls, &ts->memory_budget))
            muxclientSetDetachedPaused(t, child_ls, tunnelConsumerPaused(t, child_l, false));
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
    if (defer)
        muxDeferredClosesSchedule(&worker->deferred_closes, t, wid, muxclientDeliverDeferredChild);

    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&parent_ls->parent_state->packed_budget);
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
            if (child_ls->close_state == kMuxChildCloseParentGonePending ||
                child_ls->close_state == kMuxChildCloseLocalPending)
                muxclientDeliverDeferredChild(t, immediate_child, muxclientAdmissionClosedOnWorker(worker));
        }
        lineUnref(immediate_child);
    }
}

void muxclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    muxclient_lstate_t *ls = lineGetState(line, t);
    if (! ls->l)
        return; // Transport refusal before resource acquisition.
    if (! ls->is_child)
    {
        muxclientReleaseParent(t, line);
        return;
    }
    muxclientCancelDeferredChild(t, ls);
    if (ls->parent)
        muxCleanupAssociation(ls, reason);
    else if (ls->close_state == kMuxChildCloseParentGonePending || ls->close_state == kMuxChildCloseParentGoneDraining)
        muxclientRemoveDetachedChild(tunnelGetState(t), line, ls);
    muxclientLinestateDestroy(ls);
}

void muxclientHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_next)
{
    if (! notify_parent_next)
    {
        muxclient_lstate_t *carrier = lineGetState(parent_l, t);
        carrier->parent_finishing   = true;
        if (carrier->parent_state->credit)
            muxCreditFinishInput(carrier->parent_state->credit);
        else
            muxReactiveFinishInput(carrier);
        return;
    }
    /* Stop selection immediately, including when a child initiated the
     * request. The owner inventory and budgets survive until cleanup. */
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    parent->parent_finishing   = true;
    muxclientForgetParentSelection(tunnelGetState(t), lineGetWID(parent_l), parent_l);
    muxclientDisarmKeepalive(parent);
    // A cross-line close waits behind both inputs. A watchdog or Stop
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
