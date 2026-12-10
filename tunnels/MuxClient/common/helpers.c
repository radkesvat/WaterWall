#include "structure.h"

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

static muxclient_lstate_t *muxclientChildFromFlow(mux_child_flow_t *flow)
{
    return flow ? (muxclient_lstate_t *) ((uint8_t *) flow - offsetof(muxclient_lstate_t, child_flow)) : NULL;
}

/* Each caller owns a physical parent reference across callbacks. */
static muxclient_lstate_t *muxclientOutputParent(tunnel_t *t, line_t *parent_l)
{
    if (UNLIKELY(! lineIsAlive(parent_l)))
        return NULL;
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(parent->parent_state == NULL || parent->parent_finishing))
        return NULL;
    return parent;
}

static bool muxclientParentActive(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    return muxclientOutputParent(t, parent_l) != NULL &&
           ! muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]);
}

static bool muxclientLocalReleaseReady(tunnel_t *t, line_t *parent_l)
{
    if (! muxclientParentActive(t, parent_l))
        return false;
    muxclient_lstate_t  *parent = lineGetState(parent_l, t);
    muxclient_tstate_t  *ts     = tunnelGetState(t);
    mux_parent_output_t *output = &parent->parent_state->output;
    return ! output->transport_paused && output->charge <= ts->parent_write_resume_threshold;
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

    if (ts->max_children != 0 && ls->children_count >= ts->max_children)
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

static bool muxclientParentShouldCloseWhenIdle(muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls)
{
    return parent_ls->selection_retired || muxclientCheckConnectionIsExhausted(ts, parent_ls);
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
    LOGI("MuxClient: main line stats wid=%u children-count=%u children-close-pending=%u "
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

static bool muxclientCreateParentLine(tunnel_t *t, wid_t wid, line_t **selection_slot)
{
    line_t             *parent_l  = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parent_l), IP_PROTO_TCP);
    muxclient_lstate_t *parent_ls = lineGetState(parent_l, t);

    muxclientLinestateInitialize(t, parent_ls, parent_l, false, 0);
    parent_ls->parent_state->selection_slot = selection_slot;
    muxclientRegisterParent(tunnelGetState(t), parent_ls);
    assert(*selection_slot == NULL);
    *selection_slot = parent_l;

    if (! lineCallWithRef(parent_l, tunnelNextUpStreamInit, t))
    {
        return false;
    }

    muxclientScheduleParentStatsLog(t, parent_l);
    return true;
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
    mux_parent_output_t *output  = &parent_ls->parent_state->output;
    if (output->pumping || output->notifying || bufferqueueGetEntryCount(&output->pending) != 0)
    {
        return;
    }
    lineRef(parent_l);
    muxclientUnregisterParent(ts, parent_ls);
    muxclientLinestateDestroy(parent_ls);
    tunnelNextUpStreamFinish(t, parent_l);

    lineDestroy(parent_l);
    lineUnref(parent_l);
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
    if (parent->children_count == 0)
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

        // Finish/Init may re-enter selection, close another slot, or quiesce.
        if (muxclientAdmissionClosedOnWorker(worker))
            return NULL;
        if (*slot == NULL && ! muxclientCreateParentLine(t, wid, slot))
        {
            return NULL;
        }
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
        if (parent_l == NULL)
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
    {
        if (! muxclientCreateParentLine(t, wid, &ts->worker_states[wid].unsatisfied_line))
        {
            return NULL;
        }
    }

    return ts->worker_states[wid].unsatisfied_line;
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

    muxclientLeaveConnection(child_ls);
    muxclientReleaseParentInputForChildClose(parent_ls, child_ls);
    if (notify_child_prev && (parent_ls->parent_state->child_close_depth > 1 || child_ls->deferred_close.line != NULL))
    {
        child_ls->close_state = kMuxClientChildCloseLocalPending;
        muxclientDeferChild(t, child_ls);
    }
    else
    {
        muxclientCancelDeferredChild(t, child_ls);
        muxclientLinestateDestroy(child_ls);
        if (notify_child_prev)
            tunnelPrevDownStreamFinish(t, child_l);
    }

    if (! muxclientParentActive(t, parent_l))
        return;
    // A peer-close drain owes no second Close to the same peer.
    if (notify_peer)
    {
        sbuf_t *finishpacket_buf = muxParentOutputControlBuffer(lineGetBufferPool(parent_l));
        if (open_submitted)
            muxMakeMuxFrame(finishpacket_buf, cid, kMuxFlagClose);
        else
            muxMakeMuxOpenCloseFrames(finishpacket_buf, cid);
        if (! muxclientSendParentOutput(t, parent_l, finishpacket_buf, NULL, kMuxFlagClose))
            return;
    }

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

bool muxclientSendControlFrame(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls, line_t *child_l,
                               mux_cid_t cid, uint8_t flag)
{
    if (parent_ls->parent_finishing)
        return false;
    muxclient_lstate_t *child       = lineGetState(child_l, t);
    buffer_pool_t      *pool        = lineGetBufferPool(parent_l);
    sbuf_t             *control_buf = muxParentOutputControlBuffer(pool);
    muxMakeMuxFrame(control_buf, cid, flag);
    lineRef(child_l);
    const bool parent_alive = muxclientSendParentOutput(t, parent_l, control_buf, child, flag);
    const bool child_alive =
        lineIsAlive(child_l) && child->parent == parent_ls && child->close_state == kMuxClientChildCloseOpen;
    lineUnref(child_l);
    return parent_alive && child_alive;
}

bool muxclientSendChildFlowPause(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls, line_t *child_l,
                                 muxclient_lstate_t *child_ls)
{
    if (parent_ls->parent_finishing || child_ls->close_state != kMuxClientChildCloseOpen || child_ls->flow_paused_sent)
    {
        return true;
    }

    return muxclientSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowPause);
}

/*
 * Queue pressure must not pause reads on the shared parent transport. Such a pause
 * blocks every child on the parent until the particular local child that caused it
 * starts draining again. Per-child FlowPause/FlowResume already asks the peer to stop
 * producing for that cid; the aggregate memory bound below protects the process
 * without turning one indefinitely blocked destination into a parent-wide stall.
 */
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

bool muxclientPauseChildSource(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *child, bool peer_flow,
                               bool parent_write)
{
    if (peer_flow)
        child->child_flow.peer_flow_paused = true;
    if (parent_write && child->parent != NULL && child->close_state == kMuxClientChildCloseOpen)
        muxclientAddLocalHold(child);
    lineRef(parent_l);
    muxclientSyncChildSource(t, child);
    const bool alive = muxclientOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return alive;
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
    lineRef(parent_l);
    muxclientSyncChildSource(t, child);
    const bool alive = muxclientOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return alive;
}

void muxclientChildSourceStarted(tunnel_t *t, line_t *child_l)
{
    /* A borrowed child can still be live after Finish clears its slot. */
    muxclient_lstate_t *child    = lineGetState(child_l, t);
    line_t             *parent_l = child->parent ? child->parent->l : NULL;
    if (parent_l)
    {
        lineRef(parent_l);
        /* Still defer this child's notification while the pump settles an
         * already-low aggregate latch and other ready children. */
        muxclientDrainParentOutput(t, parent_l);
    }
    if (lineIsAlive(child_l))
    {
        child = lineGetState(child_l, t);
        if (child->is_child)
        {
            child->child_flow.source_starting = false;
            const bool attached =
                parent_l && muxclientParentActive(t, parent_l) && child->parent == lineGetState(parent_l, t);
            if (child->close_state == kMuxClientChildCloseOpen && attached)
            {
                if (child->parent->parent_state->output.sources_throttled)
                    muxclientAddLocalHold(child);
                else if (muxclientLocalReleaseReady(t, parent_l))
                    muxclientRemoveLocalHold(child);
            }
            if (attached || child->close_state != kMuxClientChildCloseOpen)
                muxclientSyncChildSource(t, child);
        }
    }
    if (parent_l)
    {
        muxclientDrainParentOutput(t, parent_l);
        lineUnref(parent_l);
    }
}

static bool muxclientCloseChildForQueueLimit(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts,
                                             muxclient_lstate_t *parent_ls, muxclient_lstate_t *child_ls,
                                             const char *reason, size_t rejected_candidate_charge)
{
    const mux_cid_t cid           = child_ls->connection_id;
    const size_t    child_charge  = bufferqueueGetCharge(&child_ls->pending_child_data);
    const size_t    parent_charge = bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge;

    if (rejected_candidate_charge != 0)
    {
        LOGW("MuxClient: closing child cid %u because %s "
             "(child-retained-charge=%zu candidate-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             rejected_candidate_charge,
             parent_charge);
    }
    else
    {
        LOGW("MuxClient: closing child cid %u because %s "
             "(child-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             parent_charge);
    }

    /* Detach and destroy the child before submitting Close: a queued control
     * can cross high water and re-enter any producer during notification. */
    lineRef(parent_l);
    muxclientCloseChildKeepParent(t, ts, parent_l, parent_ls, child_ls, true);
    const bool parent_alive = lineIsAlive(parent_l) && ! parent_ls->parent_finishing;
    lineUnref(parent_l);
    return parent_alive;
}

/*
 * Return the actual largest queued child. Children remain in ownership-list
 * insertion order; replacing on an equal size makes the stable tie-break prefer
 * the oldest attached child.
 */
static muxclient_lstate_t *muxclientFindLargestQueuedChild(muxclient_lstate_t *parent_ls)
{
    muxclient_lstate_t *largest      = NULL;
    size_t              largest_size = 0;

    for (muxclient_lstate_t *child_ls = parent_ls->child_next; child_ls != NULL; child_ls = child_ls->child_next)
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
bool muxclientEnforceParentReceiveLimit(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t       *ts        = tunnelGetState(t);
    muxclient_lstate_t       *parent_ls = lineGetState(parent_l, t);
    muxclient_parent_state_t *state     = parent_ls->parent_state;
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
        muxclient_lstate_t *victim = muxclientFindLargestQueuedChild(parent_ls);
        if (victim == NULL)
        {
            LOGW("MuxClient: incoming assembly cannot fit parent receive limit (incoming=%zu children=%zu limit=%u)",
                 splicestreamCharge(state->read_stream),
                 bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                 ts->parent_buffer_limit);
            muxclientHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
        if (! muxclientCloseChildForQueueLimit(
                t, parent_l, ts, parent_ls, victim, "parent receive queue capacity reached its limit", 0))
        {
            lineUnref(parent_l);
            return false;
        }
        // Close may re-enter input, remove siblings, quiesce, or destroy this parent.
        if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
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
            LOGW("MuxClient: parent receive pressure cleanup made no progress (limit=%u)", ts->parent_buffer_limit);
            muxclientHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
    }
    state->receive_enforcing = false;
    lineUnref(parent_l);
    return true;
}

bool muxclientQueueChildPayload(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                                muxclient_lstate_t *child_ls, sbuf_t *buf)
{
    assert(child_ls->close_state == kMuxClientChildCloseOpen);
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
        return muxclientCloseChildForQueueLimit(t,
                                                parent_l,
                                                ts,
                                                parent_ls,
                                                child_ls,
                                                child_add_overflows || parent_add_overflows
                                                    ? "retained queue-charge accounting cannot represent another entry"
                                                    : "another retained queue entry would reach its child limit",
                                                candidate_charge);
    }

    /* Admitted queue charge also bounds aggregate bytes and entries. The bound
     * accounting budget has no finite limits, so insertion cannot refuse. */
    buf = bufferqueuePushBack(&child_ls->pending_child_data, buf);
    assert(sbufGetQueueCharge(buf) == candidate_charge);

    return muxclientEnforceParentReceiveLimit(t, parent_l);
}

static bool muxclientHandleChildBufferAfterDrain(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts,
                                                 muxclient_lstate_t *parent_ls, line_t *child_l,
                                                 muxclient_lstate_t *child_ls)
{
    size_t pending_bytes = bufferqueueGetLength(&child_ls->pending_child_data);

    if (child_ls->close_state == kMuxClientChildCloseOpen && ! child_ls->paused && child_ls->flow_paused_sent &&
        pending_bytes < ts->child_buffer_resume_threshold)
    {
        return muxclientSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowResume);
    }

    return true;
}

muxclient_child_drain_result_t muxclientDrainAttachedChild(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls,
                                                           line_t *child_l, muxclient_lstate_t *child_ls)
{
    muxclient_tstate_t *ts = tunnelGetState(t);

    assert(child_ls->parent == parent_ls);
    assert(child_ls->close_state != kMuxClientChildCloseParentGoneDraining);

    if (child_ls->close_state == kMuxClientChildCloseOpen && muxclientDeferOpenChildInput(t, child_ls))
        return kMuxClientChildDrainBlocked;
    lineRef(parent_l);
    while (! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&child_ls->pending_child_data);

        if (! lineCallWithRefWithBuf(child_l, tunnelPrevDownStreamPayload, t, buf))
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainChildGone;
        }

        if (! lineIsAlive(parent_l))
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainParentGone;
        }

        child_ls = lineGetState(child_l, t);
        if (child_ls->parent != parent_ls || child_ls->deferred_close.line != NULL)
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainParentGone;
        }

        if (child_ls->paused)
        {
            break;
        }

        if (! muxclientHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainParentGone;
        }
        if (child_ls->deferred_close.line != NULL)
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainBlocked;
        }
    }

    if (! child_ls->paused && ! muxclientHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
    {
        lineUnref(parent_l);
        return kMuxClientChildDrainParentGone;
    }

    const muxclient_child_drain_result_t result = ! child_ls->paused && child_ls->deferred_close.line == NULL &&
                                                          bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
                                                      ? kMuxClientChildDrainReadyToFinish
                                                      : kMuxClientChildDrainBlocked;
    lineUnref(parent_l);
    return result;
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
    bufferqueueDestroy(&child->pending_child_data);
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
    assert(lineIsOnCurrentWorker(child_l));
    assert(child_ls->close_state == kMuxClientChildCloseParentGoneDraining);
    assert(child_ls->parent == NULL);

    while (! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&child_ls->pending_child_data);

        if (! lineCallWithRefWithBuf(child_l, tunnelPrevDownStreamPayload, t, buf))
        {
            return kMuxClientChildDrainChildGone;
        }

        child_ls = lineGetState(child_l, t);
        if (! child_ls->is_child || child_ls->close_state == kMuxClientChildCloseLocalPending)
            return kMuxClientChildDrainChildGone;
        if (UNLIKELY(child_ls->close_state != kMuxClientChildCloseParentGoneDraining || child_ls->parent != NULL))
        {
            LOGF("MuxClient: detached child changed association while draining");
            abortProgramNow(1);
        }
    }

    return ! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
               ? kMuxClientChildDrainReadyToFinish
               : kMuxClientChildDrainBlocked;
}

void muxclientFinalizeDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls)
{
    assert(child_ls->close_state == kMuxClientChildCloseParentGoneDraining);
    assert(! child_ls->paused);
    assert(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0);

    muxclientRemoveDetachedChild(tunnelGetState(t), child_l, child_ls);
    muxclientLinestateDestroy(child_ls);
    tunnelPrevDownStreamFinish(t, child_l);
}

void muxclientAbortDetachedChild(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, bool notify_child_prev)
{
    muxclientRemoveDetachedChild(tunnelGetState(t), child_l, child_ls);
    muxclientLinestateDestroy(child_ls);
    if (notify_child_prev)
    {
        tunnelPrevDownStreamFinish(t, child_l);
    }
}

void muxclientFinishPendingChild(tunnel_t *t, muxclient_lstate_t *child_ls, bool notify_child_prev)
{
    assert(child_ls->close_state == kMuxClientChildCloseParentGonePending ||
           child_ls->close_state == kMuxClientChildCloseLocalPending);
    assert(child_ls->parent == NULL);
    line_t *child_l = child_ls->l;
    muxclientCancelDeferredChild(t, child_ls);
    muxclientRemoveDetachedChild(tunnelGetState(t), child_l, child_ls);
    muxclientLinestateDestroy(child_ls);
    if (notify_child_prev)
        tunnelPrevDownStreamFinish(t, child_l);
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
    muxclientCancelDeferredChild(t, child_ls);
    muxclientLinestateDestroy(child_ls);
    tunnelPrevDownStreamFinish(t, child_l);

    if (! lineIsAlive(parent_l))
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
    bool parent_alive = lineIsAlive(parent_l);
    if (result == kMuxClientChildDrainReadyToFinish)
        parent_alive = muxclientFinalizeAttachedPeerClose(t, parent_l, ts, parent_ls, child_ls);
    else if (result == kMuxClientChildDrainBlocked)
    {
        // This is the child whose Close is being processed, so publish its own hold now.
        muxclientSyncChildSourceNow(t, child_ls);
        parent_alive = lineIsAlive(parent_l);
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
        lineRef(parent_l);
        muxclientSyncChildSource(t, child_ls);
        if (lineIsAlive(child_l) && muxclientParentActive(t, parent_l) && child_ls->parent == parent &&
            child_ls->close_state == kMuxClientChildCloseOpen && ! child_ls->paused &&
            child_ls->deferred_close.line == NULL)
            muxclientResumeAttachedInput(t, child_ls);
        lineUnref(parent_l);
        return;
    }

    assert(child_ls->close_state == kMuxClientChildCloseParentGonePending);
    if (stopping || muxclientAdmissionClosedOnWorker(worker))
    {
        muxclientFinishPendingChild(t, child_ls, true);
        return;
    }

    child_ls->close_state = kMuxClientChildCloseParentGoneDraining;
    /* In-flight delivery is accounted like an ordinary detached drain. Only a
     * child newly blocked by a Payload callback needs a new retention decision. */
    muxclientSetDetachedPaused(t, child_ls, child_ls->paused);
    const muxclient_child_drain_result_t result = muxclientDrainDetachedChild(t, child_l, child_ls);
    if (result == kMuxClientChildDrainChildGone)
        return;
    if (result == kMuxClientChildDrainReadyToFinish)
    {
        muxclientFinalizeDetachedChild(t, child_l, child_ls);
        return;
    }
    assert(result == kMuxClientChildDrainBlocked);
    muxclientSyncChildSource(t, child_ls);
}

void muxclientHandleParentLoss(tunnel_t *t, line_t *parent_l, bool notify_parent_next)
{
    muxclient_tstate_t       *ts        = tunnelGetState(t);
    muxclient_lstate_t       *parent_ls = lineGetState(parent_l, t);
    const wid_t               wid       = lineGetWID(parent_l);
    muxclient_worker_state_t *worker    = &ts->worker_states[wid];
    assert(lineIsOnCurrentWorker(parent_l));
    assert(! parent_ls->parent_finishing && parent_ls->parent_state != NULL);

    lineRef(parent_l);
    parent_ls->parent_finishing = true;
    muxclientForgetParentSelection(ts, wid, parent_l);
    if (parent_ls->parent_state->owned)
        muxclientUnregisterParent(ts, parent_ls);

    const uint32_t children = parent_ls->children_count;
    const bool     defer    = children > 1 || parent_ls->parent_state->child_close_depth != 0 ||
                       (children == 1 && parent_ls->child_next->deferred_close.line != NULL);
    line_t *immediate_child = NULL;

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
    if (notify_parent_next)
        tunnelNextUpStreamFinish(t, parent_l);
    lineDestroy(parent_l);
    lineUnref(parent_l);

    if (immediate_child != NULL)
    {
        if (lineIsAlive(immediate_child))
        {
            muxclient_lstate_t *child_ls = lineGetState(immediate_child, t);
            if (child_ls->close_state == kMuxClientChildCloseParentGonePending ||
                child_ls->close_state == kMuxClientChildCloseLocalPending)
                muxclientDeliverDeferredChild(t, immediate_child, false);
        }
        lineUnref(immediate_child);
    }
}

/* Capture every allocation before the first callback: A may destroy B. */
static line_t **muxclientSnapshotChildren(tunnel_t *t, line_t *parent_l, bool local, size_t *count)
{
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    *count                     = local ? parent->parent_state->local_holds.count : parent->children_count;
    size_t     bytes           = 0;
    if (! memoryTryComputeArraySize(*count, sizeof(line_t *), &bytes))
    {
        LOGE("MuxClient: child snapshot size is not representable");
        muxclientHandleParentLoss(t, parent_l, true);
        return NULL;
    }
    line_t            **lines = *count ? memoryAllocate(bytes) : NULL;
    muxclient_lstate_t *child =
        local ? muxclientChildFromFlow(parent->parent_state->local_holds.head) : parent->child_next;
    for (size_t i = 0; i < *count; ++i)
    {
        assert(child != NULL);
        lines[i] = child->l;
        lineRef(lines[i]);
        child = local ? muxclientChildFromFlow(child->child_flow.hold_next) : child->child_next;
    }
    assert(child == NULL);
    return lines;
}

static void muxclientNotifyParentGate(tunnel_t *t, line_t *parent_l)
{
    muxclient_lstate_t *parent = muxclientOutputParent(t, parent_l);
    if (! parent || parent->parent_state->output.notifying)
        return;
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxclientSnapshotChildren(t, parent_l, false, &count);
    if (count && ! lines)
        return;
    for (size_t i = 0; i < count; ++i)
    {
        if (muxclientParentActive(t, parent_l) && parent->parent_state->output.sources_throttled &&
            lineIsAlive(lines[i]))
        {
            muxclient_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxClientChildCloseOpen)
                discard muxclientPauseChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxclientOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.notifying = false;
}

static void muxclientReleaseLocalHolds(tunnel_t *t, line_t *parent_l)
{
    muxclient_lstate_t *parent             = lineGetState(parent_l, t);
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxclientSnapshotChildren(t, parent_l, true, &count);
    if (count && ! lines)
        return;
    bool releasing = true;
    for (size_t i = 0; i < count; ++i)
    {
        releasing =
            releasing && muxclientLocalReleaseReady(t, parent_l) && ! parent->parent_state->output.sources_throttled;
        if (releasing && lineIsAlive(lines[i]))
        {
            muxclient_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxClientChildCloseOpen &&
                child->child_flow.parent_write_paused && ! child->child_flow.source_starting)
                discard muxclientResumeChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxclientOutputParent(t, parent_l);
    if (parent)
    {
        parent->parent_state->output.notifying = false;
        if (muxclientParentActive(t, parent_l) && parent->parent_state->output.sources_throttled)
            muxclientNotifyParentGate(t, parent_l);
    }
}

void muxclientDrainParentOutput(tunnel_t *t, line_t *parent_l)
{
    if (! muxclientParentActive(t, parent_l))
        return;
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (parent->parent_state->output.pumping)
        return;
    lineRef(parent_l);
    parent->parent_state->output.pumping = true;
    while (muxclientParentActive(t, parent_l))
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
                muxclientReleaseLocalHolds(t, parent_l);
        }
        if (! muxclientParentActive(t, parent_l))
            break;
        parent = lineGetState(parent_l, t);
        output = &parent->parent_state->output;
        if (output->transport_paused || ! bufferqueueGetEntryCount(&output->pending))
            break;
        /* A new snapshot requires FIFO progress; starting children finish in Init/Est. */
        sbuf_t *buf = muxParentOutputPop(output);
        tunnelNextUpStreamPayload(t, parent_l, buf);
    }
    parent = muxclientOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.pumping = false;
    if (parent && ! parent->parent_state->output.notifying && parent->children_count == 0 &&
        muxclientParentShouldCloseWhenIdle(ts, parent))
        muxclientCloseIdleExhaustedParentLine(t, ts, lineGetWID(parent_l), parent_l, parent);
    lineUnref(parent_l);
}

/* Writer and parent references belong to the submission, including non-opening Data. */
static void muxclientHoldWriter(tunnel_t *t, line_t *parent_l, line_t *writer_l)
{
    if (! writer_l || ! muxclientParentActive(t, parent_l) || ! lineIsAlive(writer_l))
        return;
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    muxclient_lstate_t *writer = lineGetState(writer_l, t);
    if (writer->parent == parent && writer->close_state == kMuxClientChildCloseOpen &&
        (parent->parent_state->output.transport_paused || parent->parent_state->output.sources_throttled))
        discard muxclientPauseChildSource(t, parent_l, writer, false, true);
}

bool muxclientSendParentOutput(tunnel_t *t, line_t *parent_l, sbuf_t *buf, muxclient_lstate_t *child, uint8_t flag)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    buffer_pool_t      *pool   = lineGetBufferPool(parent_l);
    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) || parent->parent_finishing)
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
            LOGE("MuxClient: parent write queue %s "
                 "(retained-charge=%zu candidate-charge=%zu limit=%u)",
                 reason,
                 output->charge,
                 candidate_charge,
                 ts->parent_write_limit);
            bufferpoolReuseBuffer(pool, buf);
            muxclientHandleParentLoss(t, parent_l, true);
            if (writer_l)
                lineUnref(writer_l);
            lineUnref(parent_l);
            return false;
        }
    }
    /* Admission and wire-state publication precede forwarding and gate fanout. */
    if (child != NULL)
    {
        if (flag == kMuxFlagData)
            child->open_frame_submitted = true;
        if (flag == kMuxFlagFlowPause)
            child->flow_paused_sent = true;
        if (flag == kMuxFlagFlowResume)
            child->flow_paused_sent = false;
    }
    if (direct)
    {
        output->pumping = true;
        tunnelNextUpStreamPayload(t, parent_l, buf);
        parent = muxclientOutputParent(t, parent_l);
        if (parent)
            parent->parent_state->output.pumping = false;
    }
    else if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxclientNotifyParentGate(t, parent_l);
    }
    muxclientHoldWriter(t, parent_l, writer_l);
    muxclientDrainParentOutput(t, parent_l);
    muxclientHoldWriter(t, parent_l, writer_l);
    const bool alive = muxclientOutputParent(t, parent_l) != NULL;
    if (writer_l)
        lineUnref(writer_l);
    lineUnref(parent_l);
    return alive;
}

void muxclientSendSpliceBatch(tunnel_t *t, line_t *parent_l, sbuf_t *input, muxclient_lstate_t *child)
{
    muxclient_tstate_t  *ts     = tunnelGetState(t);
    muxclient_lstate_t  *parent = lineGetState(parent_l, t);
    mux_parent_output_t *output = &parent->parent_state->output;
    lineRef(parent_l);
    line_t *writer_l = child->l;
    lineRef(writer_l);
    const size_t input_bytes   = sbufGetLength(input);
    const size_t queued_charge = output->charge;
    if (! muxEncodeSpliceBatch(lineGetBufferPool(parent_l),
                               input,
                               child->connection_id,
                               ! child->open_frame_submitted,
                               output,
                               ts->parent_write_limit))
    {
        LOGE("MuxClient: closing parent: complete splice batch admission refused "
             "(queued_charge_bytes=%zu, incoming_payload_bytes=%zu, parent_write_limit_charge_bytes=%u)",
             queued_charge,
             input_bytes,
             ts->parent_write_limit);
        muxclientHandleParentLoss(t, parent_l, true);
        lineUnref(writer_l);
        lineUnref(parent_l);
        return;
    }
    child->open_frame_submitted = true;
    if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxclientNotifyParentGate(t, parent_l);
    }
    muxclientHoldWriter(t, parent_l, writer_l);
    muxclientDrainParentOutput(t, parent_l);
    muxclientHoldWriter(t, parent_l, writer_l);
    lineUnref(writer_l);
    lineUnref(parent_l);
}
