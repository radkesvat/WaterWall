#include "structure.h"

#include "loggers/network_logger.h"

static bool rejectFreshOpen(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls, mux_cid_t cid,
                            const char *reason, uint32_t aggregate_limit, bool aggregate_evaluated)
{
    muxserver_tstate_t *ts     = tunnelGetState(t);
    const uint64_t      now_ms = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(parent_l)));

    if (! muxserverConsumeRejectedOpenToken(parent_ls, now_ms))
    {
        if (atomicLogRateLimiterShouldLog(&ts->protocol_abuse_log_limiter, kMuxServerAdmissionLogIntervalMs))
        {
            LOGW("MuxServer: closing parent on worker %u after sustained rejected Opens (latest cid=%u, "
                 "reject_burst=%u, reject_refill_per_second=%u)",
                 (unsigned int) lineGetWID(parent_l),
                 (unsigned int) cid,
                 (unsigned) kMuxServerRejectedOpenBurst,
                 (unsigned) kMuxServerRejectedOpenRefillPerSecond);
        }
        muxserverHandleParentLoss(t, parent_l, true);
        return false;
    }

    if (atomicLogRateLimiterShouldLog(&ts->resource_admission_log_limiter, kMuxServerAdmissionLogIntervalMs))
    {
        LOGW("MuxServer: rejecting fresh Open cid %u on worker %u: %s "
             "(parent_live_children=%u, max_children=%u, aggregate_live_snapshot=%u, aggregate_limit=%u, "
             "aggregate_limit_kind=%s)",
             (unsigned int) cid,
             (unsigned int) lineGetWID(parent_l),
             reason,
             parent_ls->children_count,
             ts->max_children,
             (unsigned int) atomicLoadRelaxed(&ts->live_children_count),
             aggregate_limit,
             aggregate_evaluated ? "effective" : "configured_not_evaluated");
    }

    /* A Credit Mux Open already has a counted session. Leaving it unattached queues RESET
     * and lets the decoder retire crossed DATA through the peer's terminal marker. */
    if (parent_ls->parent_state->credit != NULL)
        return true;

    return muxserverReactiveSendClose(t, parent_l, cid);
}

bool muxserverOpenChild(tunnel_t *t, line_t *parent_l, mux_cid_t cid)
{
    muxserver_lstate_t *parent_ls = lineGetState(parent_l, t);
    LOGD("MuxServer: UpStreamPayload: Open frame received, cid: %u", cid);

    muxserver_tstate_t *ts       = tunnelGetState(t);
    muxserver_lstate_t *existing = muxserverFindChildByConnectionId(parent_ls, cid);
    if (existing != NULL)
    {
        if (atomicLogRateLimiterShouldLog(&ts->protocol_abuse_log_limiter, kMuxServerAdmissionLogIntervalMs))
        {
            LOGW("MuxServer: closing parent on duplicate Open cid %u", (unsigned int) cid);
        }
        muxserverHandleParentLoss(t, parent_l, true);
        return false;
    }

    const wid_t wid = lineGetWID(parent_l);
    if (UNLIKELY(muxserverAdmissionClosedOnWorker(&ts->worker_states[wid])))
        return false;

    if (parent_ls->children_count >= ts->max_children)
    {
        return rejectFreshOpen(
            t, parent_l, parent_ls, cid, "per-parent live-child limit reached", ts->max_live_children, false);
    }

    const muxserver_memory_admission_t admission = muxserverEvaluateMemoryAdmission(ts);
    if (admission.gate_transitioned &&
        atomicLogRateLimiterShouldLog(&ts->memory_transition_log_limiter, kMuxServerAdmissionLogIntervalMs))
    {
        LOGW("MuxServer: memory admission gate %s at snapshot generation %llu (reserve=%u)",
             admission.gate_closed ? "closed" : "reopened",
             (unsigned long long) admission.snapshot_generation,
             ts->memory_reserve);
    }
    if (! admission.permits_memory)
    {
        return rejectFreshOpen(
            t, parent_l, parent_ls, cid, "memory pressure gate is closed", admission.effective_ceiling, true);
    }
    if (! muxserverTryReserveLiveChildSlot(ts, admission.effective_ceiling))
    {
        return rejectFreshOpen(t,
                               parent_l,
                               parent_ls,
                               cid,
                               admission.snapshot_status == kSystemMemorySnapshotFresh
                                   ? "aggregate live-child limit reached"
                                   : "memory-snapshot fallback live-child limit reached",
                               admission.effective_ceiling,
                               true);
    }

    if (UNLIKELY(! muxserverEnsureChildIdleTable(t, parent_l)))
    {
        muxserverReleaseLiveChildSlot(ts);
        return rejectFreshOpen(
            t, parent_l, parent_ls, cid, "worker idle timer admission is closed", admission.effective_ceiling, true);
    }

    line_t *child_l = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child_l), IP_PROTO_TCP);
    muxserver_lstate_t *new_child_ls = lineGetState(child_l, t);
    muxserverLinestateInitialize(t, new_child_ls, child_l, true, cid);
    new_child_ls->child_slot_reserved = true;
    muxserverArmChildIdle(t, new_child_ls);
    muxserverJoinConnection(parent_ls, new_child_ls);

    lineRef(parent_l);
    new_child_ls->child_flow.source_starting = true;
    lineRef(child_l);
    tunnelNextUpStreamInit(t, child_l);
    if (lineIsAlive(child_l))
        muxserverChildSourceStarted(t, child_l);
    lineUnref(child_l);
    bool parent_alive = lineIsAlive(parent_l);
    lineUnref(parent_l);
    return parent_alive;
}
