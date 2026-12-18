#include "MuxServer/parent.h"

#include "loggers/network_logger.h"

static void muxserverRunDeferredClose(tunnel_t *t, line_t *child_l, bool stopping);
static void muxserverDeferChild(tunnel_t *t, muxserver_worker_state_t *worker_state, muxserver_lstate_t *child);

static uint64_t muxserverMemoryAdmissionPack(uint64_t generation, bool closed)
{
    if (UNLIKELY(generation > (UINT64_MAX >> 1U)))
    {
        LOGF("MuxServer: memory admission generation is not representable");
        abortProgramNow(1);
    }
    return (generation << 1U) | (closed ? 1U : 0U);
}

muxserver_memory_admission_t muxserverEvaluateMemoryAdmission(muxserver_tstate_t *ts)
{
    system_memory_snapshot_t              snapshot = {0};
    const system_memory_snapshot_status_t status   = systemMemorySnapshotGet(&snapshot);
    muxserver_memory_admission_t          decision = {
                 .effective_ceiling   = ts->max_live_children == 0
                                            ? ts->memory_fallback_max_live_children
                                            : min(ts->max_live_children, ts->memory_fallback_max_live_children),
                 .snapshot_generation = snapshot.generation,
                 .snapshot_status     = status,
                 .reason              = kMuxServerAdmissionAllowedFallback,
                 .permits_memory      = true,
                 .gate_transitioned   = false,
                 .gate_closed         = false,
    };

    uint64_t observed = atomicLoadU64Relaxed(&ts->memory_admission_state);
    if (status != kSystemMemorySnapshotFresh)
    {
        decision.gate_closed = (observed & 1U) != 0;
        if (decision.gate_closed)
        {
            decision.permits_memory = false;
            decision.reason         = kMuxServerAdmissionRejectedPressure;
        }
        return decision;
    }

    decision.effective_ceiling = ts->max_live_children;
    for (;;)
    {
        const uint64_t observed_generation = observed >> 1U;
        const bool     was_closed          = (observed & 1U) != 0;
        if (snapshot.generation <= observed_generation)
        {
            decision.gate_closed = was_closed;
            break;
        }

        const uint32_t high_basis_points = ts->memory_high_watermark_percent * 100U;
        const uint32_t low_basis_points  = ts->memory_low_watermark_percent * 100U;
        const bool     high_pressure =
            snapshot.host_used_basis_points >= high_basis_points ||
            (snapshot.cgroup_limited && snapshot.cgroup_used_basis_points >= high_basis_points) ||
            ((uint64_t) ts->memory_reserve != 0 && snapshot.effective_available_bytes <= (uint64_t) ts->memory_reserve);
        const bool recovered =
            snapshot.host_used_basis_points <= low_basis_points &&
            (! snapshot.cgroup_limited || snapshot.cgroup_used_basis_points <= low_basis_points) &&
            ((uint64_t) ts->memory_reserve == 0 || snapshot.effective_available_bytes > (uint64_t) ts->memory_reserve);
        const bool     desired_closed = was_closed ? ! recovered : high_pressure;
        const uint64_t desired        = muxserverMemoryAdmissionPack(snapshot.generation, desired_closed);
        if (atomicCompareExchangeU64(&ts->memory_admission_state, &observed, desired))
        {
            decision.gate_closed       = desired_closed;
            decision.gate_transitioned = desired_closed != was_closed;
            break;
        }
    }

    decision.permits_memory = ! decision.gate_closed;
    decision.reason = decision.gate_closed ? kMuxServerAdmissionRejectedPressure : kMuxServerAdmissionAllowedFresh;
    return decision;
}

bool muxserverTryReserveLiveChildSlot(muxserver_tstate_t *ts, uint32_t effective_ceiling)
{
    assert(ts->max_live_children == 0 || (effective_ceiling > 0 && effective_ceiling <= ts->max_live_children));

    w_atomic_uint_value_t count = atomicLoadRelaxed(&ts->live_children_count);
    for (;;)
    {
        // Unlimited admission still keeps reservation accounting representable.
        if ((effective_ceiling != 0 && count >= effective_ceiling) || count == W_ATOMIC_UINT_VALUE_MAX)
        {
            return false;
        }
        if (atomicCompareExchangeExplicit(
                &ts->live_children_count, &count, count + 1U, memory_order_relaxed, memory_order_relaxed))
        {
            return true;
        }
    }
}

void muxserverReleaseLiveChildSlot(muxserver_tstate_t *ts)
{
    const w_atomic_uint_value_t previous = atomicSubExplicit(&ts->live_children_count, 1U, memory_order_relaxed);
    if (UNLIKELY(previous == 0))
    {
        LOGF("MuxServer: aggregate live-child reservation underflow");
        abortProgramNow(1);
    }
}

bool muxserverConsumeRejectedOpenToken(muxserver_lstate_t *parent_ls, uint64_t now_ms)
{
    assert(! parent_ls->is_child && parent_ls->parent_state != NULL);
    muxserver_rejection_bucket_t *bucket = &parent_ls->parent_state->rejection_bucket;

    if (bucket->last_refill_ms == 0)
    {
        bucket->last_refill_ms = now_ms;
    }
    else if (now_ms < bucket->last_refill_ms)
    {
        bucket->last_refill_ms = now_ms;
    }
    else
    {
        const uint64_t steps = (now_ms - bucket->last_refill_ms) / 1000U;
        if (steps != 0)
        {
            const uint64_t needed =
                (kMuxServerRejectedOpenBurst - bucket->tokens + kMuxServerRejectedOpenRefillPerSecond - 1U) /
                kMuxServerRejectedOpenRefillPerSecond;
            if (steps >= needed)
            {
                bucket->tokens = kMuxServerRejectedOpenBurst;
            }
            else
            {
                bucket->tokens += (uint32_t) steps * kMuxServerRejectedOpenRefillPerSecond;
            }
            bucket->last_refill_ms += steps * 1000U;
        }
    }

    if (bucket->tokens == 0)
    {
        return false;
    }
    bucket->tokens--;
    return true;
}

muxserver_worker_state_t *muxserverGetWorkerState(tunnel_t *t, line_t *line)
{
    muxserver_tstate_t *ts  = tunnelGetState(t);
    const wid_t         wid = lineGetWID(line);
    assert(lineIsOnCurrentWorker(line));
    if (UNLIKELY(! workerWIDIsRegistered(wid) || wid >= ts->workers_count))
    {
        LOGF("MuxServer: invalid worker %d for worker-local child state", (int) wid);
        abortProgramNow(1);
    }
    return &ts->worker_states[wid];
}

static hash_t muxserverChildIdleKey(const line_t *child_l)
{
    _Static_assert(sizeof(uintptr_t) <= sizeof(hash_t), "MuxServer child pointers must fit idle keys");
    return (hash_t) (uintptr_t) child_l;
}

static void muxserverReleaseChild(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    assert(child->is_child && child->parent == NULL);
    muxserverLinestateDestroy(t, child);
}

static void muxserverFinishOwnedChild(tunnel_t *t, line_t *child_l, bool notify_child_next)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    /* A received Finish can win while a local request waits behind Init.
     * Its detached child must no longer consult the parent's CID index. */
    child->close_state = kMuxServerChildCloseLocalPending;
    if (! notify_child_next)
    {
        muxserverReleaseChild(t, child_l);
        return;
    }
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child_l);
    ++worker_state->close_depth;
    tunnelCloseFrom(t, child_l, muxserverReleaseChild);
    --worker_state->close_depth;
}

static void muxserverCloseShutdownChild(tunnel_t *t, muxserver_lstate_t *parent_ls, muxserver_lstate_t *child_ls,
                                        bool notify_child_next)
{
    line_t *child_l = child_ls->l;
    if (parent_ls->parent_state->credit != NULL)
        muxCreditDetach(parent_ls->parent_state->credit, child_ls->connection_id, false);
    muxserverLeaveConnection(child_ls);
    muxserverReleaseParentInputForChildClose(parent_ls, child_ls);
    muxserverFinishOwnedChild(t, child_l, notify_child_next);
}

static void muxserverOnChildIdleExpire(local_idle_item_t *item)
{
    muxserver_lstate_t *child_ls = item->userdata;
    tunnel_t           *t        = child_ls->t;
    line_t             *child_l  = child_ls->l;
    muxserver_tstate_t *ts       = tunnelGetState(t);
    const mux_cid_t     cid      = child_ls->connection_id;
    const bool          active   = child_ls->child_has_payload_activity;
    const wid_t         wid      = lineGetWID(child_l);
    local_idle_table_t *table    = item->table;

    assert(child_ls->is_child && child_ls->child_idle_item == item);
    const bool natural_expiry = item->expiring && ! item->removed && table != NULL;
    const bool drain_expiry   = ! item->expiring && item->removed && table == NULL;
    if (UNLIKELY(! natural_expiry && ! drain_expiry))
    {
        LOGF("MuxServer: child idle callback entered with an invalid item lifecycle");
        abortProgramNow(1);
    }

    child_ls->child_idle_item = NULL;
    if (natural_expiry && UNLIKELY(! localidletableRemoveIdleItem(table, item)))
    {
        LOGF("MuxServer: naturally expiring child idle item could not be detached");
        abortProgramNow(1);
    }

    /* The item is logically invalid after detach. Child destruction and the
     * Close callback below may immediately recycle this line address and arm a
     * replacement item with the same pointer key. */

    if (! drain_expiry && atomicLogRateLimiterShouldLog(&ts->idle_expiry_log_limiter, kMuxServerAdmissionLogIntervalMs))
    {
        LOGW("MuxServer: expiring %s idle child cid %u on worker %u",
             active ? "active" : "initial",
             (unsigned int) cid,
             (unsigned int) wid);
    }

    if (child_ls->close_state == kMuxServerChildCloseLocalPending ||
        child_ls->close_state == kMuxServerChildCloseParentGonePending ||
        child_ls->close_state == kMuxServerChildCloseParentGoneDraining)
    {
        muxserverAbortDetachedChild(t, child_l, child_ls, true);
        return;
    }

    muxserver_lstate_t *parent_ls = child_ls->parent;
    assert(parent_ls != NULL);
    if (drain_expiry)
    {
        muxserverCloseShutdownChild(t, parent_ls, child_ls, true);
        return;
    }
    muxserverCloseChildKeepParent(t, parent_ls->l, parent_ls, child_ls, true);
}

bool muxserverEnsureChildIdleTable(tunnel_t *t, line_t *l)
{
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, l);
    if (worker_state->child_idle_table == NULL)
    {
        worker_state->child_idle_table = localIdleTableTryCreate(getWorkerLoop(lineGetWID(l)));
    }
    return worker_state->child_idle_table != NULL;
}

void muxserverArmChildIdle(tunnel_t *t, muxserver_lstate_t *child_ls)
{
    assert(child_ls->is_child && child_ls->child_idle_item == NULL);
    muxserver_tstate_t       *ts           = tunnelGetState(t);
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child_ls->l);
    assert(worker_state->child_idle_table != NULL);
    child_ls->child_idle_item = localidletableCreateItem(worker_state->child_idle_table,
                                                         muxserverChildIdleKey(child_ls->l),
                                                         child_ls,
                                                         muxserverOnChildIdleExpire,
                                                         ts->initial_child_idle_timeout_ms);
    if (UNLIKELY(child_ls->child_idle_item == NULL))
    {
        LOGF("MuxServer: duplicate child idle key");
        abortProgramNow(1);
    }
}

void muxserverRefreshChildIdle(tunnel_t *t, muxserver_lstate_t *child_ls)
{
    assert(child_ls->is_child && child_ls->child_idle_item != NULL);
    muxserver_tstate_t       *ts           = tunnelGetState(t);
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child_ls->l);
    if (UNLIKELY(worker_state->child_idle_table == NULL))
    {
        LOGF("MuxServer: active child has no worker idle table");
        abortProgramNow(1);
    }
    child_ls->child_has_payload_activity = true;
    localidletableKeepIdleItemForAtleast(
        worker_state->child_idle_table, child_ls->child_idle_item, ts->active_child_idle_timeout_ms);
}

/* Owner-worker registry. The local reason is membership, not an emitted Pause. */
static void muxserverAddLocalHold(muxserver_lstate_t *child)
{
    if (child->child_flow.parent_write_paused)
        return;
    assert(child->parent != NULL && child->close_state == kMuxServerChildCloseOpen);
    muxHoldAdd(&child->parent->parent_state->local_holds, &child->child_flow);
}

static void muxserverRemoveLocalHold(muxserver_lstate_t *child)
{
    if (! child->child_flow.parent_write_paused)
        return;
    assert(child->parent != NULL);
    muxHoldRemove(&child->parent->parent_state->local_holds, &child->child_flow);
}

void muxserverJoinConnection(muxserver_lstate_t *parent, muxserver_lstate_t *child)
{
    assert(child != NULL && parent != NULL && child->is_child && (parent->is_child == false));
    if (UNLIKELY(parent->parent_state == NULL || parent->children_count == UINT32_MAX ||
                 muxserverFindChildByConnectionId(parent, child->connection_id) != NULL))
    {
        LOGF("MuxServer: duplicate CID insertion or parent child-count overflow");
        abortProgramNow(1);
    }
    if (UNLIKELY(
            ! muxserver_child_map_t_insert(&parent->parent_state->child_map, child->connection_id, child).inserted))
    {
        LOGF("MuxServer: failed to publish child CID index entry");
        abortProgramNow(1);
    }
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

void muxserverLeaveConnection(muxserver_lstate_t *child)
{
    if (UNLIKELY(child == NULL || ! child->is_child || child->parent == NULL))
    {
        LOGF("MuxServer: attempted to unlink a child without a live parent link");
        abortProgramNow(1);
    }

    muxserver_lstate_t        *parent = child->parent;
    muxserver_child_map_t_iter indexed =
        muxserver_child_map_t_find(&parent->parent_state->child_map, child->connection_id);
    if (UNLIKELY(indexed.ref == muxserver_child_map_t_end(&parent->parent_state->child_map).ref ||
                 indexed.ref->second != child))
    {
        LOGF("MuxServer: child CID index disagrees with ownership list");
        abortProgramNow(1);
    }
    muxserver_child_map_t_erase_at(&parent->parent_state->child_map, indexed);
    if (parent->parent_state->output.writer == child->l)
        parent->parent_state->output.writer = NULL;
    muxserverRemoveLocalHold(child);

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
        LOGF("MuxServer: parent child-count underflow");
        abortProgramNow(1);
    }
    child->parent->children_count--;

    child->parent     = NULL;
    child->child_prev = NULL;
    child->child_next = NULL;
}

muxserver_lstate_t *muxserverFindChildByConnectionId(muxserver_lstate_t *parent, mux_cid_t cid)
{
    assert(parent != NULL && ! parent->is_child && parent->parent_state != NULL);
    muxserver_child_map_t_iter found = muxserver_child_map_t_find(&parent->parent_state->child_map, cid);
    return found.ref == muxserver_child_map_t_end(&parent->parent_state->child_map).ref ? NULL : found.ref->second;
}

typedef struct muxserver_parent_stats_s
{
    uint32_t parent_write_paused;
    uint32_t peer_flow_paused;
    uint32_t child_read_paused;
    uint32_t child_write_paused;
    uint32_t children_close_pending;
} muxserver_parent_stats_t;

static void muxserverCollectParentStats(muxserver_lstate_t *parent_ls, muxserver_parent_stats_t *stats)
{
    memoryZero(stats, sizeof(*stats));

    for (muxserver_lstate_t *child_ls = parent_ls->child_next; child_ls != NULL; child_ls = child_ls->child_next)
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
        if (child_ls->close_state == kMuxServerChildClosePeerDraining)
        {
            stats->children_close_pending++;
        }
    }
}

static void muxserverParentStatsLogTask(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t *ts        = tunnelGetState(t);
    if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
    {
        return;
    }

    muxserver_lstate_t *parent_ls = lineGetState(parent_l, t);

    if (! ts->log_main_line_stats || parent_ls->is_child)
    {
        return;
    }

    muxserver_parent_stats_t stats;
    muxserverCollectParentStats(parent_ls, &stats);

    mux_parent_output_t *output = &parent_ls->parent_state->output;
    const uint64_t       now_us = wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l)));
    LOGI("MuxServer: main line stats wid=%u children-count=%u wire-session-count=%u children-close-pending=%u "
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
            lineScheduleDelayedTask(parent_l, muxserverParentStatsLogTask, kMuxMainLineStatsLogIntervalMs, t, NULL);
        discard result;
    }
}

void muxserverScheduleParentStatsLog(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
    {
        return;
    }

    if (! ts->log_main_line_stats)
    {
        return;
    }

    /* Optional statistics sampling is intentionally lossy under pressure. */
    const line_task_submit_result_e result =
        lineScheduleDelayedTask(parent_l, muxserverParentStatsLogTask, kMuxMainLineStatsLogIntervalMs, t, NULL);
    discard result;
}

static void muxserverCloseChildKeepParentImpl(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                              muxserver_lstate_t *child_ls, bool notify_child_next,
                                              muxserver_worker_state_t *worker_state)
{
    if (muxserverAdmissionClosedOnWorker(worker_state))
    {
        muxserverCloseShutdownChild(t, parent_ls, child_ls, notify_child_next);
        return;
    }

    line_t         *child_l     = child_ls->l;
    const mux_cid_t cid         = child_ls->connection_id;
    const bool      notify_peer = child_ls->close_state == kMuxServerChildCloseOpen;

    /* A Credit Mux session owns accepted outgoing bytes beyond the exact child lifetime.
     * The engine has already marked any peer terminal before calling us. */
    if (parent_ls->parent_state->credit != NULL)
        muxCreditDetach(parent_ls->parent_state->credit, cid, notify_child_next);
    muxserverLeaveConnection(child_ls);
    muxserverReleaseParentInputForChildClose(parent_ls, child_ls);

    if (notify_child_next && worker_state->close_depth > 1)
    {
        /* Retire routing now. The nested local close starts after the active
         * close returns, unless this child's next side closes it first. */
        child_ls->close_state = kMuxServerChildCloseLocalPending;
        muxserverDeferChild(t, worker_state, child_ls);
    }
    else
    {
        muxserverFinishOwnedChild(t, child_l, notify_child_next);
    }

    if (! notify_peer || muxserverOutputParent(t, parent_l) == NULL)
        return;

    if (parent_ls->parent_state->credit != NULL)
    {
        muxCreditPump(parent_ls->parent_state->credit);
        return;
    }

    discard muxserverReactiveSendClose(t, parent_l, cid);
}

void muxserverCloseChildKeepParent(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                   muxserver_lstate_t *child_ls, bool notify_child_next)
{
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, parent_l);
    lineRef(parent_l);
    ++worker_state->close_depth;
    muxserverCloseChildKeepParentImpl(t, parent_l, parent_ls, child_ls, notify_child_next, worker_state);
    --worker_state->close_depth;
    lineUnref(parent_l);
}

void muxserverReleaseParentInputForChildClose(muxserver_lstate_t *parent_ls, muxserver_lstate_t *child_ls)
{
    assert(child_ls->pending_child_data.budget == &parent_ls->parent_state->child_queue_budget);
    discard parent_ls;
    bufferqueueDestroy(&child_ls->pending_child_data);
}

static void muxserverDeferChild(tunnel_t *t, muxserver_worker_state_t *worker_state, muxserver_lstate_t *child)
{
    muxDeferredCloseAdd(&worker_state->deferred_closes, &child->deferred_close, child->l);
    muxDeferredClosesSchedule(&worker_state->deferred_closes, t, lineGetWID(child->l), muxserverRunDeferredClose);
}

/* The next queued write and an ordered peer Close must both wait for
 * feedback from the last handoff. One worker wake covers all siblings. */
bool muxserverWaitForChildFeedback(tunnel_t *t, muxserver_lstate_t *child)
{
    if (child->paused ||
        (bufferqueueGetEntryCount(&child->pending_child_data) == 0 && ! tunnelDispatchHasFeedback(child->l)) ||
        tunnelDispatchCanStartBatch(child->l))
        return false;
    muxserverDeferChild(t, muxserverGetWorkerState(t, child->l), child);
    return true;
}

bool muxserverDeferChildDelivery(tunnel_t *t, muxserver_lstate_t *child)
{
    if (child->deferred_close.line != NULL)
        return true;
    muxserver_worker_state_t *worker = muxserverGetWorkerState(t, child->l);
    if (worker->close_depth == 0)
        return false;
    muxserverDeferChild(t, worker, child);
    return true;
}

static void muxserverSyncChildSource(tunnel_t *t, muxserver_lstate_t *child)
{
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child->l);
    const bool                child_open   = child->close_state == kMuxServerChildCloseOpen;
    if (muxserverAdmissionClosedOnWorker(worker_state) || child->deferred_close.line != NULL ||
        child->close_state == kMuxServerChildCloseParentGonePending)
        return;
    if (worker_state->close_depth != 0 && ! child->child_flow.source_starting &&
        muxChildSourcePaused(&child->child_flow, child_open) != child->child_flow.source_pause_notified)
    {
        /* A Close frame can cross the output gate and pause a sibling whose
         * receiver calls back through the same parent. Keep the holds in place. */
        muxserverDeferChild(t, worker_state, child);
        return;
    }
    muxChildFlowSync(t,
                     child->l,
                     &child->child_flow,
                     child_open,
                     muxserverAdmissionClosedOnWorker(worker_state),
                     kMuxChildrenTowardNext);
}

/* The decoder, writer or output pump already pins the parent through
 * pressure fanout. Recheck the association before continuing. */
bool muxserverPauseChildSource(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *child, bool peer_flow,
                               bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = true;
    if (parent_write && child->parent != NULL && child->close_state == kMuxServerChildCloseOpen)
        muxserverAddLocalHold(child);
    muxserverSyncChildSource(t, child);
    return muxserverOutputParent(t, parent_l) != NULL;
}

bool muxserverResumeChildSource(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *child, bool peer_flow,
                                bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = false;
    if (parent_write)
        muxserverRemoveLocalHold(child);
    /* Peer Resume may arrive before aggregate fanout reaches this child. */
    if (child->parent != NULL && child->close_state == kMuxServerChildCloseOpen &&
        child->parent->parent_state->output.sources_throttled)
        muxserverAddLocalHold(child);
    muxserverSyncChildSource(t, child);
    return muxserverOutputParent(t, parent_l) != NULL;
}

void muxserverChildSourceStarted(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child    = lineGetState(child_l, t);
    /* Open can be decoded on a busy carrier. A submitted Init then still
     * has to run, including any output, pressure or rejection it produces. */
    if (linePendingDispatchCount(child_l) != 0)
    {
        muxserverDeferChild(t, muxserverGetWorkerState(t, child_l), child);
        return;
    }
    if (child->parent != NULL && child->parent->parent_state->credit != NULL)
    {
        child->child_flow.source_starting = false;
        muxserverSyncChildSource(t, child);
        return;
    }
    line_t             *parent_l = child->parent ? child->parent->l : NULL;
    if (parent_l)
    {
        lineRef(parent_l);
        /* Still defer this child's notification while the pump settles an
         * already-low aggregate latch and other ready children. */
        muxserverReactiveDrain(t, parent_l);
    }
    if (lineCanStartWork(child_l, t))
    {
        child->child_flow.source_starting = false;
        const bool attached =
            parent_l && muxserverParentActive(t, parent_l) && child->parent == lineGetState(parent_l, t);
        if (child->close_state == kMuxServerChildCloseOpen && attached)
        {
            if (child->parent->parent_state->output.sources_throttled)
                muxserverAddLocalHold(child);
            else if (muxserverLocalReleaseReady(t, parent_l))
                muxserverRemoveLocalHold(child);
        }
        if (attached || child->close_state != kMuxServerChildCloseOpen)
            muxserverSyncChildSource(t, child);
    }
    if (parent_l)
    {
        muxserverReactiveDrain(t, parent_l);
        lineUnref(parent_l);
    }
}

muxserver_detached_registry_t *muxserverGetDetachedRegistry(tunnel_t *t, line_t *child_l)
{
    muxserver_tstate_t *ts  = tunnelGetState(t);
    const wid_t         wid = lineGetWID(child_l);

    assert(lineIsOnCurrentWorker(child_l));
    if (UNLIKELY(! workerWIDIsRegistered(wid) || wid >= ts->workers_count))
    {
        LOGF("MuxServer: invalid worker %d for detached child registry", (int) wid);
        abortProgramNow(1);
    }
    return &ts->worker_states[wid].detached_registry;
}

static void muxserverRegisterDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls)
{
    muxserver_detached_registry_t *registry = muxserverGetDetachedRegistry(t, child_l);

    assert(child_ls->parent == NULL);
    assert(child_ls->close_state == kMuxServerChildCloseParentGonePending ||
           child_ls->close_state == kMuxServerChildCloseParentGoneDraining);
    if (UNLIKELY(! bufferqueueTryRebindBudget(&child_ls->pending_child_data, &registry->queue_budget)))
    {
        LOGF("MuxServer: detached retained queue accounting overflow");
        abortProgramNow(1);
    }
    if (UNLIKELY(child_ls->detached_registered || child_ls->detached_prev != NULL || child_ls->detached_next != NULL ||
                 registry->count == UINT32_MAX))
    {
        LOGF("MuxServer: duplicate detached registration or child-count overflow");
        abortProgramNow(1);
    }

    child_ls->detached_prev = NULL;
    child_ls->detached_next = registry->head;
    if (registry->head != NULL)
    {
        registry->head->detached_prev = child_ls;
    }
    registry->head                = child_ls;
    child_ls->detached_registered = true;
    registry->count++;
}

static void muxserverRemoveDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls,
                                         buffer_budget_t *surviving_budget)
{
    muxserver_tstate_t            *ts       = tunnelGetState(t);
    muxserver_detached_registry_t *registry = muxserverGetDetachedRegistry(t, child_l);
    if (UNLIKELY(! child_ls->detached_registered || child_ls->parent != NULL || registry->count == 0 ||
                 child_ls->pending_child_data.budget != &registry->queue_budget))
    {
        LOGF("MuxServer: attempted to remove an absent or inconsistent detached child");
        abortProgramNow(1);
    }

    if (child_ls->detached_prev != NULL)
    {
        child_ls->detached_prev->detached_next = child_ls->detached_next;
    }
    else
    {
        if (UNLIKELY(registry->head != child_ls))
        {
            LOGF("MuxServer: detached registry head link is inconsistent");
            abortProgramNow(1);
        }
        registry->head = child_ls->detached_next;
    }
    if (child_ls->detached_next != NULL)
    {
        child_ls->detached_next->detached_prev = child_ls->detached_prev;
    }

    registry->count--;
    child_ls->detached_prev       = NULL;
    child_ls->detached_next       = NULL;
    child_ls->detached_registered = false;

    if (surviving_budget == NULL)
        muxDetachedQueueDestroy(&ts->memory_budget, &child_ls->pending_child_data);
    else if (UNLIKELY(! bufferqueueTryRebindBudget(&child_ls->pending_child_data, surviving_budget)))
    {
        LOGF("MuxServer: writable detached child queue accounting overflow");
        abortProgramNow(1);
    }

    /* A paused detached child may validly have an empty queue. */
    const buffer_budget_cost_t retained = bufferbudgetGetUsage(&registry->queue_budget);
    if (UNLIKELY(registry->blocked_count > registry->count || registry->blocked_charge > retained.charge ||
                 (registry->blocked_count == 0 && registry->blocked_charge != 0) ||
                 (registry->count == 0) != (registry->head == NULL) ||
                 (registry->count == 0 && (retained.bytes != 0 || retained.charge != 0))))
    {
        LOGF("MuxServer: detached registry count/head/charge invariant failed");
        abortProgramNow(1);
    }
}

static void muxserverReleaseBlockedQuota(muxserver_detached_registry_t *registry, const muxserver_lstate_t *child)
{
    const size_t charge = bufferqueueGetCharge(&child->pending_child_data);
    assert(registry->blocked_count != 0 && registry->blocked_charge >= charge);
    --registry->blocked_count;
    registry->blocked_charge -= charge;
}

muxserver_child_drain_result_t muxserverDrainDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    assert(child_ls->close_state == kMuxServerChildCloseParentGoneDraining);
    assert(child_ls->parent == NULL);
    assert(child_ls->detached_registered);
    if (child_ls->paused || muxserverWaitForChildFeedback(t, child_ls))
        return kMuxServerChildDrainBlocked;
    while (bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = muxDetachedQueuePop(&ts->memory_budget, &child_ls->pending_child_data);

        // A nonempty drain runs only in the deferred child callback.
        // Reverse Finish and pressure wait for the captured batch to return.
        tunnelNextUpStreamPayload(t, child_l, buf);
        if (muxserverWaitForChildFeedback(t, child_ls))
            return kMuxServerChildDrainBlocked;
    }

    return kMuxServerChildDrainReadyToFinish;
}

void muxserverFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls)
{
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxserverAbortDetachedChild(t, child_l, child_ls, true);
}

void muxserverAbortDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls, bool notify_child_next)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    assert(child_ls->parent == NULL);
    if (child_ls->detached_registered)
    {
        if (child_ls->paused)
            muxserverReleaseBlockedQuota(muxserverGetDetachedRegistry(t, child_l), child_ls);
        muxserverRemoveDetachedChild(t, child_l, child_ls, NULL);
    }
    else
        muxDetachedQueueDestroy(&ts->memory_budget, &child_ls->pending_child_data);
    muxserverFinishOwnedChild(t, child_l, notify_child_next);
}

static void muxserverFinalizeAttachedPeerClose(tunnel_t *t, muxserver_lstate_t *child_ls)
{
    line_t *child_l = child_ls->l;

    assert(child_ls->close_state == kMuxServerChildClosePeerDraining);
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxserverReleaseParentInputForChildClose(child_ls->parent, child_ls);
    muxserverLeaveConnection(child_ls);
    muxserverFinishOwnedChild(t, child_l, true);
}

bool muxserverAdvancePeerClose(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                               muxserver_lstate_t *child_ls)
{
    assert(child_ls->close_state == kMuxServerChildClosePeerDraining);
    if (child_ls->deferred_close.line != NULL)
        return true;

    line_t                   *child_l      = child_ls->l;
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child_l);
    if (worker_state->close_depth != 0)
    {
        muxserverDeferChild(t, worker_state, child_ls);
        return true;
    }

    lineRef(parent_l);
    ++worker_state->close_depth;
    const muxserver_child_drain_result_t result =
        muxserverDrainAttachedChild(t, parent_l, parent_ls, child_l, child_ls);
    if (result == kMuxServerChildDrainReadyToFinish)
        muxserverFinalizeAttachedPeerClose(t, child_ls);
    else if (result == kMuxServerChildDrainBlocked)
        muxChildFlowSync(t,
                         child_l,
                         &child_ls->child_flow,
                         false,
                         muxserverAdmissionClosedOnWorker(worker_state),
                         kMuxChildrenTowardNext);

    --worker_state->close_depth;
    const bool parent_alive = muxserverOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return parent_alive;
}

bool muxserverBeginPeerCloseDrain(tunnel_t *t, line_t *parent_l, muxserver_tstate_t *ts, muxserver_lstate_t *parent_ls,
                                  muxserver_lstate_t *child_ls)
{
    discard ts;
    assert(child_ls->close_state == kMuxServerChildCloseOpen);
    muxserverRemoveLocalHold(child_ls);
    child_ls->close_state = kMuxServerChildClosePeerDraining;
    return muxserverAdvancePeerClose(t, parent_l, parent_ls, child_ls);
}

void muxserverSetDetachedPaused(tunnel_t *t, muxserver_lstate_t *child, bool paused)
{
    assert(child->parent == NULL);
    assert(child->close_state == kMuxServerChildCloseParentGonePending ||
           child->close_state == kMuxServerChildCloseParentGoneDraining);
    const bool already_blocked = child->detached_registered && child->paused;
    child->paused              = paused;
    if (paused == already_blocked)
        return;

    muxserver_worker_state_t      *worker   = muxserverGetWorkerState(t, child->l);
    muxserver_detached_registry_t *registry = &worker->detached_registry;
    if (! paused)
    {
        muxserverReleaseBlockedQuota(registry, child);
        if (child->close_state == kMuxServerChildCloseParentGonePending)
            muxserverRemoveDetachedChild(t, child->l, child, &worker->pending_close_budget);
        return;
    }

    /* A writable delivery stays in the registry while its callback runs. Only
     * blocked siblings count against admission, including before their deferred turn. */
    muxserver_tstate_t *ts     = tunnelGetState(t);
    const size_t        charge = bufferqueueGetCharge(&child->pending_child_data);
    if ((ts->detached_child_limit != kMuxDetachedLimitUnlimited &&
         registry->blocked_count >= ts->detached_child_limit - 1U) ||
        (ts->detached_buffer_limit != kMuxDetachedLimitUnlimited &&
         muxQueueChargeWouldReachLimit(registry->blocked_charge, charge, ts->detached_buffer_limit)))
    {
        LOGW("MuxServer: aborting detached child cid %u at worker backlog limit "
             "(child-retained-charge=%zu existing-blocked-children=%u existing-blocked-charge=%zu "
             "child-limit=%u charge-limit=%u)",
             (unsigned int) child->connection_id,
             charge,
             registry->blocked_count,
             registry->blocked_charge,
             ts->detached_child_limit,
             ts->detached_buffer_limit);
        const bool draining = child->close_state == kMuxServerChildCloseParentGoneDraining;
        if (child->detached_registered)
            muxserverRemoveDetachedChild(t, child->l, child, NULL);
        else
            muxDetachedQueueDestroy(&ts->memory_budget, &child->pending_child_data);
        child->close_state = kMuxServerChildCloseLocalPending;
        if (draining)
            muxserverDeferChild(t, worker, child);
        return;
    }
    if (! child->detached_registered)
        muxserverRegisterDetachedChild(t, child->l, child);
    /* Registration already proved that the full registry count and charge fit. */
    ++registry->blocked_count;
    registry->blocked_charge += charge;
}

static void muxserverRunDeferredClose(tunnel_t *t, line_t *child_l, bool stopping)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    assert(lineIsAlive(child_l) && child->is_child && child->l == child_l);

    if (child->close_state == kMuxServerChildCloseLocalPending || (stopping && child->parent == NULL))
    {
        muxserverAbortDetachedChild(t, child_l, child, true);
        return;
    }
    if (stopping)
        return; // The idle inventory owns shutdown of still-attached children.
    if (child->child_flow.source_starting)
    {
        if (child->close_state == kMuxServerChildCloseOpen)
        {
            muxserverChildSourceStarted(t, child_l);
            if (! lineCanStartWork(child_l, t) || child->deferred_close.line != NULL)
                return;
        }
        else
            child->child_flow.source_starting = false;
    }
    if (child->close_state == kMuxServerChildClosePeerDraining)
    {
        muxserver_lstate_t *parent = child->parent;
        discard             muxserverAdvancePeerClose(t, parent->l, parent, child);
        return;
    }
    if (child->close_state == kMuxServerChildCloseParentGonePending)
    {
        if (! child->detached_registered)
            muxserverRegisterDetachedChild(t, child_l, child);
        child->close_state = kMuxServerChildCloseParentGoneDraining;
    }

    if (child->close_state == kMuxServerChildCloseParentGoneDraining)
    {
        /* A reverse Pause waits for this callback to return. The
         * delivery helper can finish the child locally, so return there. */
        if (child->paused)
            muxserverSyncChildSource(t, child);
        else
            muxserverDeliverChildData(t, child);
        return;
    }

    /* A reverse response waits for the enclosing deferred batch. Source
     * synchronization may itself publish a later owner turn. */
    assert(child->close_state == kMuxServerChildCloseOpen);
    muxserverSyncChildSource(t, child);
    if (! child->paused && child->deferred_close.line == NULL)
    {
        if (child->parent->parent_state->credit != NULL)
            muxCreditPump(child->parent->parent_state->credit);
        else
            muxserverDeliverChildData(t, child);
    }
}

static void muxserverReleaseParent(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t       *ts           = tunnelGetState(t);
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, parent_l);
    muxserver_lstate_t       *parent       = lineGetState(parent_l, t);
    assert(parent->parent_state != NULL);
    const uint32_t child_count = parent->children_count;
    const bool     defer = child_count > 1 || worker_state->close_depth != 0 || parent->parent_state->defer_children ||
                       (child_count == 1 && parent->child_next->deferred_close.line != NULL);
    line_t *only_child    = NULL;

    parent->parent_finishing = true;
    const size_t queued_charge = muxMemoryDetachQueues(
        &ts->memory_budget, &parent->parent_state->memory_charge, &parent->parent_state->child_queue_budget);
    /* A child Finish can close a neighboring MuxClient carrier and return
     * through another child. Retire every CID before notifying either side. */
    while (parent->child_next != NULL)
    {
        muxserver_lstate_t *child = parent->child_next;
        assert(child->close_state == kMuxServerChildCloseOpen ||
               child->close_state == kMuxServerChildClosePeerDraining);
        muxDeferredCloseRemove(&worker_state->deferred_closes, &child->deferred_close);
        muxserverLeaveConnection(child);
        child->close_state = kMuxServerChildCloseParentGonePending;
        if (child->paused)
            muxserverSetDetachedPaused(t, child, true);
        else if (UNLIKELY(
                     ! bufferqueueTryRebindBudget(&child->pending_child_data, &worker_state->pending_close_budget)))
        {
            LOGF("MuxServer: pending child queue accounting overflow");
            abortProgramNow(1);
        }
        if (defer)
            muxDeferredCloseAdd(&worker_state->deferred_closes, &child->deferred_close, child->l);
        else
        {
            only_child = child->l;
            lineRef(only_child);
        }
    }
    LOGD("MuxServer: parent loss children=%u queued-charge-before-loss=%zu", child_count, queued_charge);
    muxserverLinestateDestroy(t, parent);

    if (defer && child_count != 0)
        muxDeferredClosesSchedule(&worker_state->deferred_closes, t, lineGetWID(parent_l), muxserverRunDeferredClose);
    if (only_child != NULL)
    {
        if (lineCanStartWork(only_child, t))
            muxserverRunDeferredClose(t, only_child, muxserverAdmissionClosedOnWorker(worker_state));
        lineUnref(only_child);
    }
}

void muxserverHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_prev)
{
    if (! notify_parent_prev)
    {
        muxserver_lstate_t *carrier = lineGetState(parent_l, t);
        carrier->parent_finishing   = true;
        if (carrier->parent_state->credit)
            muxCreditFinishInput(carrier->parent_state->credit);
        muxserverReleaseParent(t, parent_l);
        return;
    }
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    /* A failed child Close can request retirement on the carrier's
     * line. Its own close frame is gone when the carrier runs cleanup. */
    if (muxserverGetWorkerState(t, parent_l)->close_depth)
        parent->parent_state->defer_children = true;
    parent->parent_finishing = true;
    tunnelCloseFrom(t, parent_l, muxserverReleaseParent);
}
