#include "structure.h"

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

static void muxserverFinishOwnedChild(tunnel_t *t, line_t *child_l, bool notify_child_next)
{
    assert(lineIsAlive(child_l));
    if (notify_child_next)
    {
        muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child_l);
        ++worker_state->close_depth;
        tunnelNextUpStreamFinish(t, child_l);
        --worker_state->close_depth;
    }
    lineDestroy(child_l);
}

static void muxserverCloseShutdownChild(tunnel_t *t, muxserver_lstate_t *parent_ls, muxserver_lstate_t *child_ls,
                                        bool notify_child_next)
{
    line_t *child_l = child_ls->l;
    muxserverLeaveConnection(child_ls);
    muxserverReleaseParentInputForChildClose(parent_ls, child_ls);
    muxserverLinestateDestroy(t, child_ls);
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

static muxserver_lstate_t *muxserverChildFromFlow(mux_child_flow_t *flow)
{
    return flow ? (muxserver_lstate_t *) ((uint8_t *) flow - offsetof(muxserver_lstate_t, child_flow)) : NULL;
}

/* Each caller owns a physical parent reference across callbacks. */
static muxserver_lstate_t *muxserverOutputParent(tunnel_t *t, line_t *parent_l)
{
    if (UNLIKELY(! lineIsAlive(parent_l)))
        return NULL;
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(parent->parent_state == NULL || parent->parent_finishing))
        return NULL;
    return parent;
}

static bool muxserverParentActive(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    return muxserverOutputParent(t, parent_l) != NULL &&
           ! muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]);
}

static bool muxserverLocalReleaseReady(tunnel_t *t, line_t *parent_l)
{
    if (! muxserverParentActive(t, parent_l))
        return false;
    muxserver_lstate_t  *parent = lineGetState(parent_l, t);
    muxserver_tstate_t  *ts     = tunnelGetState(t);
    mux_parent_output_t *output = &parent->parent_state->output;
    return ! output->transport_paused && output->charge <= ts->parent_write_resume_threshold;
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
        if (child_ls->child_flow.peer_flow_paused || child_ls->child_flow.parent_write_paused)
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
    LOGI("MuxServer: main line stats wid=%u children-count=%u children-close-pending=%u "
         "childs-read-paused=%u childs-write-paused=%u "
         "parent-child-queue-charge=%zu parent-input-queue-charge=%zu "
         "parent-output-queued-bytes=%zu parent-output-queue-charge=%zu parent-output-queue-items=%zu "
         "parent-transport-paused=%s parent-sources-throttled=%s "
         "children-parent-write-paused=%u children-peer-flow-paused=%u "
         "parent-output-throttle-ms=%llu parent-output-last-throttle-ms=%llu "
         "parent-write-buffer-pause-threshold=%u parent-write-buffer-resume-threshold=%u parent-write-buffer-limit=%u",
         (unsigned int) lineGetWID(parent_l),
         parent_ls->children_count,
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
         ts->parent_write_limit);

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
        muxserverLinestateDestroy(t, child_ls);
        muxserverFinishOwnedChild(t, child_l, notify_child_next);
    }

    if (! notify_peer || muxserverOutputParent(t, parent_l) == NULL)
        return;

    sbuf_t *finishpacket_buf = muxParentOutputControlBuffer(lineGetBufferPool(parent_l));
    muxMakeMuxFrame(finishpacket_buf, cid, kMuxFlagClose);
    discard muxserverSendParentOutput(t, parent_l, finishpacket_buf, NULL, kMuxFlagClose);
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

bool muxserverSendControlFrame(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls, line_t *child_l,
                               mux_cid_t cid, uint8_t flag)
{
    if (parent_ls->parent_finishing)
        return false;
    muxserver_lstate_t *child       = lineGetState(child_l, t);
    buffer_pool_t      *pool        = lineGetBufferPool(parent_l);
    sbuf_t             *control_buf = muxParentOutputControlBuffer(pool);
    muxMakeMuxFrame(control_buf, cid, flag);
    lineRef(child_l);
    const bool parent_alive = muxserverSendParentOutput(t, parent_l, control_buf, child, flag);
    const bool child_open =
        lineIsAlive(child_l) && child->parent == parent_ls && child->close_state == kMuxServerChildCloseOpen;
    lineUnref(child_l);
    return parent_alive && child_open;
}

bool muxserverSendChildFlowPause(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls, line_t *child_l,
                                 muxserver_lstate_t *child_ls)
{
    if (parent_ls->parent_finishing || child_ls->close_state != kMuxServerChildCloseOpen || child_ls->flow_paused_sent)
    {
        return true;
    }

    return muxserverSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowPause);
}

/*
 * Queue pressure must not pause reads on the shared parent transport. Such a pause
 * blocks every child on the parent until the particular local child that caused it
 * starts draining again. Per-child FlowPause/FlowResume already asks the peer to stop
 * producing for that cid; the aggregate memory bound below protects the process
 * without turning one indefinitely blocked destination into a parent-wide stall.
 */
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

bool muxserverPauseChildSource(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *child, bool peer_flow,
                               bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = true;
    if (parent_write && child->parent != NULL && child->close_state == kMuxServerChildCloseOpen)
        muxserverAddLocalHold(child);
    lineRef(parent_l);
    muxserverSyncChildSource(t, child);
    const bool alive = muxserverOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return alive;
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
    lineRef(parent_l);
    muxserverSyncChildSource(t, child);
    const bool alive = muxserverOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return alive;
}

void muxserverChildSourceStarted(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child    = lineGetState(child_l, t);
    line_t             *parent_l = child->parent ? child->parent->l : NULL;
    if (parent_l)
    {
        lineRef(parent_l);
        /* Still defer this child's notification while the pump settles an
         * already-low aggregate latch and other ready children. */
        muxserverDrainParentOutput(t, parent_l);
    }
    if (lineIsAlive(child_l))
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
        muxserverDrainParentOutput(t, parent_l);
        lineUnref(parent_l);
    }
}

static bool muxserverCloseChildForQueueLimit(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                             muxserver_lstate_t *child_ls, const char *reason,
                                             size_t rejected_candidate_charge)
{
    const mux_cid_t cid           = child_ls->connection_id;
    const size_t    child_charge  = bufferqueueGetCharge(&child_ls->pending_child_data);
    const size_t    parent_charge = bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge;

    if (rejected_candidate_charge != 0)
    {
        LOGW("MuxServer: closing child cid %u because %s "
             "(child-retained-charge=%zu candidate-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             rejected_candidate_charge,
             parent_charge);
    }
    else
    {
        LOGW("MuxServer: closing child cid %u because %s "
             "(child-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             parent_charge);
    }

    /* Detach and destroy the child before submitting Close: a queued control
     * can cross high water and re-enter any producer during notification. */
    lineRef(parent_l);
    muxserverCloseChildKeepParent(t, parent_l, parent_ls, child_ls, true);
    const bool parent_alive = lineIsAlive(parent_l) && parent_ls->parent_state != NULL && ! parent_ls->parent_finishing;
    lineUnref(parent_l);
    return parent_alive;
}

/*
 * Return the actual largest queued child. Children remain in ownership-list
 * insertion order; replacing on an equal size makes the stable tie-break prefer
 * the oldest attached child.
 */
static muxserver_lstate_t *muxserverFindLargestQueuedChild(muxserver_lstate_t *parent_ls)
{
    muxserver_lstate_t *largest      = NULL;
    size_t              largest_size = 0;

    for (muxserver_lstate_t *child_ls = parent_ls->child_next; child_ls != NULL; child_ls = child_ls->child_next)
    {
        const size_t queued_charge = bufferqueueGetCharge(&child_ls->pending_child_data);
        if (queued_charge > 0 && queued_charge >= largest_size)
        {
            largest      = child_ls;
            largest_size = queued_charge;
        }
    }

    return largest;
}

/* Only pressure recovery scans children. Incoming assembly may require several
 * victims; every callback must leave a smaller total or this parent is closed. */
bool muxserverEnforceParentReceiveLimit(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t       *ts        = tunnelGetState(t);
    muxserver_lstate_t       *parent_ls = lineGetState(parent_l, t);
    muxserver_parent_state_t *state     = parent_ls->parent_state;
    if (state->receive_depth != 0 || state->receive_enforcing ||
        ! muxParentReceiveOverLimit(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                    state->read_stream,
                                    ts->parent_buffer_limit))
        return true;

    lineRef(parent_l);
    state->receive_enforcing = true;
    while (muxParentReceiveOverLimit(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                     state->read_stream,
                                     ts->parent_buffer_limit))
    {
        discard splicestreamCompact(state->read_stream);
        if (! muxParentReceiveOverLimit(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                        state->read_stream,
                                        ts->parent_buffer_limit))
            break;
        size_t  before = SIZE_MAX;
        discard muxTryParentReceiveCharge(
            bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge, state->read_stream, &before);
        muxserver_lstate_t *victim = muxserverFindLargestQueuedChild(parent_ls);
        if (victim == NULL)
        {
            LOGW("MuxServer: incoming assembly cannot fit parent receive limit (incoming=%zu children=%zu limit=%u)",
                 splicestreamCharge(state->read_stream),
                 bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                 ts->parent_buffer_limit);
            muxserverHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
        if (! muxserverCloseChildForQueueLimit(
                t, parent_l, parent_ls, victim, "parent receive queue capacity reached its limit", 0))
        {
            lineUnref(parent_l);
            return false;
        }
        // Close may re-enter input, remove siblings, quiesce, or destroy this parent.
        if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
        {
            state->receive_enforcing = false;
            lineUnref(parent_l);
            return false;
        }
        size_t after;
        if (! muxTryParentReceiveCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                        state->read_stream,
                                        &after) ||
            after >= before)
        {
            LOGW("MuxServer: parent receive pressure cleanup made no progress (limit=%u)", ts->parent_buffer_limit);
            muxserverHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
    }
    state->receive_enforcing = false;
    lineUnref(parent_l);
    return true;
}

bool muxserverQueueChildPayload(tunnel_t *t, line_t *parent_l, muxserver_tstate_t *ts, muxserver_lstate_t *parent_ls,
                                muxserver_lstate_t *child_ls, sbuf_t *buf)
{
    assert(child_ls->close_state == kMuxServerChildCloseOpen);
    assert(child_ls->parent == parent_ls);

    buf = muxPrepareRetainedCandidate(lineGetBufferPool(parent_l), buf, true);

    const size_t candidate_charge     = sbufGetQueueCharge(buf);
    const bool child_add_overflows = bufferqueueGetCharge(&child_ls->pending_child_data) > SIZE_MAX - candidate_charge;
    const bool parent_add_overflows =
        bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge > SIZE_MAX - candidate_charge;
    if (UNLIKELY(child_add_overflows || parent_add_overflows ||
                 muxQueueChargeWouldReachLimit(
                     bufferqueueGetCharge(&child_ls->pending_child_data), candidate_charge, ts->child_buffer_limit)))
    {
        lineReuseBuffer(parent_l, buf);
        return muxserverCloseChildForQueueLimit(t,
                                                parent_l,
                                                parent_ls,
                                                child_ls,
                                                child_add_overflows || parent_add_overflows
                                                    ? "retained queue-charge accounting cannot represent another entry"
                                                    : "another retained queue entry would reach its child limit",
                                                candidate_charge);
    }

    /* Admitted charge bounds payload bytes and entry storage for both the
     * queue and its unrestricted parent budget, so insertion cannot refuse. */
    buf = bufferqueuePushBack(&child_ls->pending_child_data, buf);
    assert(sbufGetQueueCharge(buf) == candidate_charge);

    return muxserverEnforceParentReceiveLimit(t, parent_l);
}

static bool muxserverHandleChildBufferAfterDrain(tunnel_t *t, line_t *parent_l, muxserver_tstate_t *ts,
                                                 muxserver_lstate_t *parent_ls, line_t *child_l,
                                                 muxserver_lstate_t *child_ls)
{
    size_t pending_bytes = bufferqueueGetLength(&child_ls->pending_child_data);

    if (child_ls->close_state == kMuxServerChildCloseOpen && ! child_ls->paused && child_ls->flow_paused_sent &&
        pending_bytes < ts->child_buffer_resume_threshold)
    {
        if (! muxserverSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowResume))
        {
            return false;
        }
    }

    return true;
}

muxserver_child_drain_result_t muxserverDrainAttachedChild(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                                           line_t *child_l, muxserver_lstate_t *child_ls)
{
    muxserver_tstate_t *ts = tunnelGetState(t);

    assert(child_ls->parent == parent_ls);
    assert(child_ls->close_state != kMuxServerChildCloseParentGoneDraining);

    lineRef(parent_l);
    while (! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&child_ls->pending_child_data);

        if (! lineCallWithRefWithBuf(child_l, tunnelNextUpStreamPayload, t, buf))
        {
            lineUnref(parent_l);
            return kMuxServerChildDrainChildGone;
        }

        if (! lineIsAlive(parent_l))
        {
            lineUnref(parent_l);
            return kMuxServerChildDrainParentGone;
        }

        child_ls = lineGetState(child_l, t);
        if (child_ls->parent != parent_ls || child_ls->deferred_close.line != NULL)
        {
            lineUnref(parent_l);
            return kMuxServerChildDrainParentGone;
        }

        if (child_ls->paused)
        {
            break;
        }

        if (! muxserverHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
        {
            lineUnref(parent_l);
            return kMuxServerChildDrainParentGone;
        }
    }

    if (! child_ls->paused && ! muxserverHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
    {
        lineUnref(parent_l);
        return kMuxServerChildDrainParentGone;
    }

    const muxserver_child_drain_result_t result =
        ! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
            ? kMuxServerChildDrainReadyToFinish
            : kMuxServerChildDrainBlocked;
    lineUnref(parent_l);
    return result;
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
        bufferqueueDestroy(&child_ls->pending_child_data);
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
    assert(child_ls->close_state == kMuxServerChildCloseParentGoneDraining);
    assert(child_ls->parent == NULL);
    assert(child_ls->detached_registered);
    while (! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&child_ls->pending_child_data);

        if (! lineCallWithRefWithBuf(child_l, tunnelNextUpStreamPayload, t, buf))
        {
            return kMuxServerChildDrainChildGone;
        }

        child_ls = lineGetState(child_l, t);
        if (child_ls->deferred_close.line != NULL)
            return kMuxServerChildDrainBlocked;
        assert(child_ls->close_state == kMuxServerChildCloseParentGoneDraining && child_ls->parent == NULL);
    }

    return ! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
               ? kMuxServerChildDrainReadyToFinish
               : kMuxServerChildDrainBlocked;
}

void muxserverFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls)
{
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxserverAbortDetachedChild(t, child_l, child_ls, true);
}

void muxserverAbortDetachedChild(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls, bool notify_child_next)
{
    assert(child_ls->parent == NULL);
    if (child_ls->detached_registered)
    {
        if (child_ls->paused)
            muxserverReleaseBlockedQuota(muxserverGetDetachedRegistry(t, child_l), child_ls);
        muxserverRemoveDetachedChild(t, child_l, child_ls, NULL);
    }
    else
        bufferqueueDestroy(&child_ls->pending_child_data);
    muxserverLinestateDestroy(t, child_ls);
    muxserverFinishOwnedChild(t, child_l, notify_child_next);
}

static void muxserverFinalizeAttachedPeerClose(tunnel_t *t, muxserver_lstate_t *child_ls)
{
    line_t *child_l = child_ls->l;

    assert(child_ls->close_state == kMuxServerChildClosePeerDraining);
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxserverLeaveConnection(child_ls);
    muxserverLinestateDestroy(t, child_ls);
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
            bufferqueueDestroy(&child->pending_child_data);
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
        if (! child->paused)
            muxserverDeliverChildData(t, child);
        /* Only a child that remains blocked needs its source held. */
        if (lineIsAlive(child_l) && child->close_state == kMuxServerChildCloseParentGoneDraining && child->paused)
            muxserverSyncChildSource(t, child);
        return;
    }

    /* Flow notification can finish or detach this child, or publish another
     * deferred handoff. The deferred queue or the parent-loss caller holds it. */
    assert(child->close_state == kMuxServerChildCloseOpen);
    muxserverSyncChildSource(t, child);
    if (lineIsAlive(child_l) && child->close_state == kMuxServerChildCloseOpen && ! child->paused &&
        child->deferred_close.line == NULL)
        muxserverDeliverChildData(t, child);
}

void muxserverHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_prev)
{
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, parent_l);
    muxserver_lstate_t       *parent       = lineGetState(parent_l, t);
    assert(parent->parent_state != NULL && ! parent->parent_finishing);
    const uint32_t child_count = parent->children_count;
    const bool     defer       = child_count > 1 || worker_state->close_depth != 0 ||
                       (child_count == 1 && parent->child_next->deferred_close.line != NULL);
    line_t *only_child    = NULL;
    size_t  queued_charge = 0;

    lineRef(parent_l);
    parent->parent_finishing = true;
    /* A child Finish can close a neighboring MuxClient carrier and return
     * through another child. Retire every CID before notifying either side. */
    while (parent->child_next != NULL)
    {
        muxserver_lstate_t *child = parent->child_next;
        assert(child->close_state == kMuxServerChildCloseOpen ||
               child->close_state == kMuxServerChildClosePeerDraining);
        const size_t charge = bufferqueueGetCharge(&child->pending_child_data);
        if (UNLIKELY(queued_charge > SIZE_MAX - charge))
        {
            LOGF("MuxServer: parent-loss retained queue accounting overflow");
            abortProgramNow(1);
        }
        queued_charge += charge;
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
    if (notify_parent_prev)
        tunnelPrevDownStreamFinish(t, parent_l);
    if (only_child != NULL)
    {
        if (lineIsAlive(only_child))
            muxserverRunDeferredClose(t, only_child, muxserverAdmissionClosedOnWorker(worker_state));
        lineUnref(only_child);
    }
    lineUnref(parent_l);
}

/* Capture every allocation before the first callback: A may destroy B. */
static line_t **muxserverSnapshotChildren(tunnel_t *t, line_t *parent_l, bool local, size_t *count)
{
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    *count                     = local ? parent->parent_state->local_holds.count : parent->children_count;
    size_t     bytes           = 0;
    if (! memoryTryComputeArraySize(*count, sizeof(line_t *), &bytes))
    {
        LOGE("MuxServer: child snapshot size is not representable");
        muxserverHandleParentLoss(t, parent_l, true);
        return NULL;
    }
    line_t            **lines = *count ? memoryAllocate(bytes) : NULL;
    muxserver_lstate_t *child =
        local ? muxserverChildFromFlow(parent->parent_state->local_holds.head) : parent->child_next;
    for (size_t i = 0; i < *count; ++i)
    {
        assert(child != NULL);
        lines[i] = child->l;
        lineRef(lines[i]);
        child = local ? muxserverChildFromFlow(child->child_flow.hold_next) : child->child_next;
    }
    assert(child == NULL);
    return lines;
}

static void muxserverNotifyParentGate(tunnel_t *t, line_t *parent_l)
{
    muxserver_lstate_t *parent = muxserverOutputParent(t, parent_l);
    if (! parent || parent->parent_state->output.notifying)
        return;
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxserverSnapshotChildren(t, parent_l, false, &count);
    if (count && ! lines)
        return;
    for (size_t i = 0; i < count; ++i)
    {
        if (muxserverParentActive(t, parent_l) && parent->parent_state->output.sources_throttled &&
            lineIsAlive(lines[i]))
        {
            muxserver_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxServerChildCloseOpen)
                discard muxserverPauseChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxserverOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.notifying = false;
}

static void muxserverReleaseLocalHolds(tunnel_t *t, line_t *parent_l)
{
    muxserver_lstate_t *parent             = lineGetState(parent_l, t);
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxserverSnapshotChildren(t, parent_l, true, &count);
    if (count && ! lines)
        return;
    bool releasing = true;
    for (size_t i = 0; i < count; ++i)
    {
        releasing =
            releasing && muxserverLocalReleaseReady(t, parent_l) && ! parent->parent_state->output.sources_throttled;
        if (releasing && lineIsAlive(lines[i]))
        {
            muxserver_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxServerChildCloseOpen &&
                child->child_flow.parent_write_paused && ! child->child_flow.source_starting)
                discard muxserverResumeChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxserverOutputParent(t, parent_l);
    if (parent)
    {
        parent->parent_state->output.notifying = false;
        if (muxserverParentActive(t, parent_l) && parent->parent_state->output.sources_throttled)
            muxserverNotifyParentGate(t, parent_l);
    }
}

void muxserverDrainParentOutput(tunnel_t *t, line_t *parent_l)
{
    if (! muxserverParentActive(t, parent_l))
        return;
    muxserver_tstate_t *ts     = tunnelGetState(t);
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    if (parent->parent_state->output.pumping)
        return;
    lineRef(parent_l);
    parent->parent_state->output.pumping = true;
    while (muxserverParentActive(t, parent_l))
    {
        parent                      = lineGetState(parent_l, t);
        mux_parent_output_t *output = &parent->parent_state->output;
        if (output->transport_paused)
            break;
        if (! output->notifying && output->charge <= ts->parent_write_resume_threshold)
        {
            if (output->sources_throttled)
                muxParentOutputSetThrottled(output, false, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
            if (parent->parent_state->local_holds.count)
                muxserverReleaseLocalHolds(t, parent_l);
        }
        if (! muxserverParentActive(t, parent_l))
            break;
        parent = lineGetState(parent_l, t);
        output = &parent->parent_state->output;
        if (output->transport_paused || ! bufferqueueGetEntryCount(&output->pending))
            break;
        /* A new snapshot requires FIFO progress; starting children finish in Init/Est. */
        sbuf_t *buf = muxParentOutputPop(output);
        tunnelPrevDownStreamPayload(t, parent_l, buf);
    }
    parent = muxserverOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.pumping = false;
    lineUnref(parent_l);
}

/* Writer and parent references belong to the submission, including non-opening Data. */
static void muxserverHoldWriter(tunnel_t *t, line_t *parent_l, line_t *writer_l)
{
    if (! writer_l || ! muxserverParentActive(t, parent_l) || ! lineIsAlive(writer_l))
        return;
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    muxserver_lstate_t *writer = lineGetState(writer_l, t);
    if (writer->parent == parent && writer->close_state == kMuxServerChildCloseOpen &&
        (parent->parent_state->output.transport_paused || parent->parent_state->output.sources_throttled))
        discard muxserverPauseChildSource(t, parent_l, writer, false, true);
}

bool muxserverSendParentOutput(tunnel_t *t, line_t *parent_l, sbuf_t *buf, muxserver_lstate_t *child, uint8_t flag)
{
    muxserver_tstate_t *ts     = tunnelGetState(t);
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    buffer_pool_t      *pool   = lineGetBufferPool(parent_l);
    if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) || parent->parent_finishing)
    {
        bufferpoolReuseBuffer(pool, buf);
        return false;
    }
    lineRef(parent_l);
    line_t *writer_l = child && flag == kMuxFlagData ? child->l : NULL;
    if (writer_l)
        lineRef(writer_l);
    mux_parent_output_t *output = &parent->parent_state->output;
    assert((flag != kMuxFlagPing && flag != kMuxFlagPong) ||
           (sbufGetLength(buf) == kMuxFrameLength && (sbufGetRawPtr(buf))[3] == flag));
    const bool direct =
        ! output->pumping && ! output->transport_paused && bufferqueueGetEntryCount(&output->pending) == 0;
    if (! direct)
    {
        buf = muxPrepareRetainedCandidate(pool, buf, false);
        const bool admitted = muxParentOutputEnqueue(output, &buf, ts->parent_write_limit);
        if (! admitted)
        {
            const size_t candidate_charge = sbufGetQueueCharge(buf);
            const char  *reason =
                output->charge > ts->parent_write_limit || candidate_charge > ts->parent_write_limit - output->charge
                     ? "resource limit exceeded"
                     : "reservation refused";
            LOGE("MuxServer: parent write queue %s "
                 "(retained-charge=%zu candidate-charge=%zu limit=%u)",
                 reason,
                 output->charge,
                 candidate_charge,
                 ts->parent_write_limit);
            bufferpoolReuseBuffer(pool, buf);
            muxserverHandleParentLoss(t, parent_l, true);
            if (writer_l)
                lineUnref(writer_l);
            lineUnref(parent_l);
            return false;
        }
    }
    /* Admission and wire-state publication precede forwarding and gate fanout. */
    if (child != NULL)
    {
        if (flag == kMuxFlagFlowPause)
            child->flow_paused_sent = true;
        if (flag == kMuxFlagFlowResume)
            child->flow_paused_sent = false;
    }
    if (direct)
    {
        output->pumping = true;
        tunnelPrevDownStreamPayload(t, parent_l, buf);
        parent = muxserverOutputParent(t, parent_l);
        if (parent)
            parent->parent_state->output.pumping = false;
    }
    else if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxserverNotifyParentGate(t, parent_l);
    }
    muxserverHoldWriter(t, parent_l, writer_l);
    muxserverDrainParentOutput(t, parent_l);
    muxserverHoldWriter(t, parent_l, writer_l);
    const bool alive = muxserverOutputParent(t, parent_l) != NULL;
    if (writer_l)
        lineUnref(writer_l);
    lineUnref(parent_l);
    return alive;
}

void muxserverSendSpliceBatch(tunnel_t *t, line_t *parent_l, sbuf_t *input, muxserver_lstate_t *child)
{
    muxserver_tstate_t  *ts     = tunnelGetState(t);
    muxserver_lstate_t  *parent = lineGetState(parent_l, t);
    mux_parent_output_t *output = &parent->parent_state->output;
    lineRef(parent_l);
    line_t *writer_l = child->l;
    lineRef(writer_l);
    const size_t input_bytes   = sbufGetLength(input);
    const size_t queued_charge = output->charge;
    if (! muxEncodeSpliceBatch(
            lineGetBufferPool(parent_l), input, child->connection_id, false, output, ts->parent_write_limit))
    {
        LOGE("MuxServer: closing parent: complete splice batch admission refused "
             "(queued_charge_bytes=%zu, incoming_payload_bytes=%zu, parent_write_limit_charge_bytes=%u)",
             queued_charge,
             input_bytes,
             ts->parent_write_limit);
        muxserverHandleParentLoss(t, parent_l, true);
        lineUnref(writer_l);
        lineUnref(parent_l);
        return;
    }
    /* Complete parent ownership precedes gate callbacks. */
    if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxserverNotifyParentGate(t, parent_l);
    }
    muxserverHoldWriter(t, parent_l, writer_l);
    muxserverDrainParentOutput(t, parent_l);
    muxserverHoldWriter(t, parent_l, writer_l);
    lineUnref(writer_l);
    lineUnref(parent_l);
}
