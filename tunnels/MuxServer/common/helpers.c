#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

static void muxserverRunDeferredClose(tunnel_t *t, line_t *child_l, bool stopping);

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

    // A Credit idle timeout is a local failure even on an empty
    // service. Abort asks the session to send Reset and cancel staging.
    if (drain_expiry || ts->flow_control == kMuxCredit || child_ls->writer || muxReactiveHasPendingData(child_ls) ||
        lineQueuedPayloadCount(child_l, true) || lineQueuedPayloadCount(child_l, false))
        tunnelFailLine(t, child_l);
    else
        tunnelCloseFrom(t, child_l);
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

bool muxserverArmChildIdle(tunnel_t *t, muxserver_lstate_t *child_ls)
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
    return child_ls->child_idle_item != NULL;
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
        if (muxChildSourcePaused(&child_ls->child_flow, true) ||
            tunnelInputAwaitingResume(child_ls->t, child_ls->l, false))
        {
            stats->child_read_paused++;
        }
        if (child_ls->child_flow.parent_write_paused)
        {
            stats->parent_write_paused++;
        }
        if (child_ls->child_flow.peer_flow_paused)
            stats->peer_flow_paused++;
        if (tunnelConsumerPaused(child_ls->t, child_ls->l, true))
        {
            stats->child_write_paused++;
        }
        if (child_ls->close_state == kMuxChildClosePeerDraining)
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
         muxChildQueueUsage(parent_ls->parent_state).charge,
         parent_ls->parent_state->credit ? muxCreditAssemblyCharge(parent_ls->parent_state->credit)
                                         : parent_ls->parent_state->assembly_charge,
         (size_t) muxOutputBytes(output),
         muxOutputCharge(output),
         (size_t) muxOutputCount(output),
         boolToYesNo(tunnelConsumerPaused(t, parent_l, false)),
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

void muxserverDeferChild(tunnel_t *t, muxserver_lstate_t *child)
{
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, child->l);
    muxDeferredCloseAdd(&worker_state->deferred_closes, &child->deferred_close, child->l);
    muxDeferredClosesSchedule(&worker_state->deferred_closes, t, lineGetWID(child->l), muxserverRunDeferredClose);
}

void muxserverSyncChildSource(tunnel_t *t, muxserver_lstate_t *child)
{
    if (child->binding)
    {
        muxReactiveSyncSource(child);
        return;
    }
    muxChildFlowSync(t,
                     child->l,
                     &child->child_flow,
                     child->close_state == kMuxChildCloseOpen,
                     muxserverAdmissionClosedOnWorker(muxserverGetWorkerState(t, child->l)),
                     kMuxChildrenTowardNext);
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
    assert(child_ls->close_state == kMuxChildCloseParentGonePending ||
           child_ls->close_state == kMuxChildCloseParentGoneDraining);
    if (UNLIKELY(! bufferqueueTryRebindBudget(&child_ls->packed, &registry->queue_budget)))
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
                 child_ls->packed.budget != &registry->queue_budget))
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
        muxDetachedQueueDestroy(&ts->memory_budget, &child_ls->packed);
    else if (UNLIKELY(! bufferqueueTryRebindBudget(&child_ls->packed, surviving_budget)))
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
    const size_t charge = bufferqueueGetCharge(&child->packed);
    assert(registry->blocked_count != 0 && registry->blocked_charge >= charge);
    --registry->blocked_count;
    registry->blocked_charge -= charge;
}

void muxserverSetDetachedPaused(tunnel_t *t, muxserver_lstate_t *child, bool paused)
{
    assert(child->parent == NULL);
    assert(child->close_state == kMuxChildCloseParentGonePending ||
           child->close_state == kMuxChildCloseParentGoneDraining);
    if (paused == child->detached_blocked)
        return;

    muxserver_worker_state_t      *worker   = muxserverGetWorkerState(t, child->l);
    muxserver_detached_registry_t *registry = &worker->detached_registry;
    if (! paused)
    {
        muxserverReleaseBlockedQuota(registry, child);
        child->detached_blocked = false;
        if (child->close_state == kMuxChildCloseParentGonePending)
            muxserverRemoveDetachedChild(t, child->l, child, &worker->pending_close_budget);
        return;
    }

    /* A writable delivery stays in the registry while its callback runs. Only
     * blocked siblings count against admission, including before their deferred turn. */
    muxserver_tstate_t *ts     = tunnelGetState(t);
    const size_t        charge = bufferqueueGetCharge(&child->packed);
    if ((ts->limits.detached_child_limit != kMuxDetachedLimitUnlimited &&
         registry->blocked_count >= ts->limits.detached_child_limit - 1U) ||
        (ts->limits.detached_buffer_limit != kMuxDetachedLimitUnlimited &&
         muxQueueChargeWouldReachLimit(registry->blocked_charge, charge, ts->limits.detached_buffer_limit)))
    {
        LOGW("MuxServer: aborting detached child cid %u at worker backlog limit "
             "(child-retained-charge=%zu existing-blocked-children=%u existing-blocked-charge=%zu "
             "child-limit=%u charge-limit=%u)",
             (unsigned int) child->connection_id,
             charge,
             registry->blocked_count,
             registry->blocked_charge,
             ts->limits.detached_child_limit,
             ts->limits.detached_buffer_limit);
        const bool draining = child->close_state == kMuxChildCloseParentGoneDraining;
        if (child->detached_registered)
            muxserverRemoveDetachedChild(t, child->l, child, NULL);
        else
            muxDetachedQueueDestroy(&ts->memory_budget, &child->packed);
        child->close_state = kMuxChildCloseLocalPending;
        if (draining)
            muxserverDeferChild(t, child);
        return;
    }
    if (! child->detached_registered)
        muxserverRegisterDetachedChild(t, child->l, child);
    /* Registration already proved that the full registry count and charge fit. */
    child->detached_blocked = true;
    ++registry->blocked_count;
    registry->blocked_charge += charge;
}

static void muxserverRunDeferredClose(tunnel_t *t, line_t *child_l, bool stopping)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    if (! muxBeginCreditDrain(child, stopping))
        return;
    if (child->close_state == kMuxChildCloseParentGonePending)
    {
        if (! child->detached_registered)
            muxserverRegisterDetachedChild(t, child_l, child);
        child->close_state = kMuxChildCloseParentGoneDraining;
    }
    muxserver_tstate_t *ts = tunnelGetState(t);
    if (muxDrainPacked(child, &ts->memory_budget) == kMuxChildDrainReadyToFinish)
    {
        tunnelCloseFrom(t, child_l);
        return;
    }
    muxserverSyncChildSource(t, child);
}

static void muxserverReleaseParent(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t       *ts           = tunnelGetState(t);
    muxserver_worker_state_t *worker_state = muxserverGetWorkerState(t, parent_l);
    muxserver_lstate_t       *parent       = lineGetState(parent_l, t);
    assert(parent->parent_state != NULL);
    parent->parent_finishing = true;
    if (! parent->parent_state->credit)
    {
        muxReactiveDetachParent(parent);
        muxserverLinestateDestroy(t, parent);
        return;
    }
    const uint32_t child_count = parent->children_count;
    const bool     defer       = child_count > 1;
    line_t        *only_child  = NULL;

    const size_t queued_charge = muxMemoryDetachQueues(
        &ts->memory_budget, &parent->parent_state->memory_charge, &parent->parent_state->packed_budget);
    /* A child Finish can close a neighboring MuxClient carrier and return
     * through another child. Retire every CID before notifying either side. */
    while (parent->child_next != NULL)
    {
        muxserver_lstate_t *child = parent->child_next;
        if (muxDetachCreditChild(child, &ts->memory_budget))
        {
            if (tunnelConsumerPaused(t, child->l, true))
                muxserverSetDetachedPaused(t, child, true);
            else if (UNLIKELY(! bufferqueueTryRebindBudget(&child->packed, &worker_state->pending_close_budget)))
            {
                LOGF("MuxServer: pending child queue accounting overflow");
                abortProgramNow(1);
            }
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

    if (defer)
        muxDeferredClosesSchedule(&worker_state->deferred_closes, t, lineGetWID(parent_l), muxserverRunDeferredClose);
    if (only_child != NULL)
    {
        if (lineCanStartWork(only_child, t))
            muxserverRunDeferredClose(t, only_child, muxserverAdmissionClosedOnWorker(worker_state));
        lineUnref(only_child);
    }
}

void muxserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    muxserver_lstate_t *ls = lineGetState(line, t);
    if (! ls->l)
        return; // Transport or memory admission refused before initialization.
    if (! ls->is_child)
    {
        muxserverReleaseParent(t, line);
        return;
    }
    if (ls->parent)
        muxCleanupAssociation(ls, reason);
    else if (ls->detached_registered)
    {
        if (ls->detached_blocked)
            muxserverReleaseBlockedQuota(muxserverGetDetachedRegistry(t, line), ls);
        muxserverRemoveDetachedChild(t, line, ls, NULL);
    }
    else if (ls->packed.budget)
    {
        muxserver_tstate_t *ts = tunnelGetState(t);
        muxDetachedQueueDestroy(&ts->memory_budget, &ls->packed);
    }
    muxserverLinestateDestroy(t, ls);
}

void muxserverHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_prev)
{
    if (! notify_parent_prev)
    {
        muxserver_lstate_t *carrier = lineGetState(parent_l, t);
        carrier->parent_finishing   = true;
        if (carrier->parent_state->credit)
            muxCreditFinishInput(carrier->parent_state->credit);
        else
            muxReactiveFinishInput(carrier);
        return;
    }
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    parent->parent_finishing   = true;
    tunnelCloseFrom(t, parent_l);
}
