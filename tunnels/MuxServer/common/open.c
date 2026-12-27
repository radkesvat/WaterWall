#include "structure.h"

#include "loggers/network_logger.h"

static void rejectFreshOpen(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls, mux_cid_t cid,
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
        return;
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
             ts->limits.max_children,
             (unsigned int) atomicLoadRelaxed(&ts->live_children_count),
             aggregate_limit,
             aggregate_evaluated ? "effective" : "configured_not_evaluated");
    }

    /* A Credit Mux Open already has a counted session. Leaving it unattached queues RESET
     * and lets the decoder retire crossed DATA through the peer's terminal marker. */
    if (parent_ls->parent_state->credit == NULL)
        discard muxReactiveSendClose(t, parent_l, cid, true);
}

void muxserverOpenChild(tunnel_t *t, line_t *parent_l, mux_cid_t cid)
{
    muxserver_lstate_t *parent_ls = lineGetState(parent_l, t);
    if (! muxParentActive(t, parent_l))
        return;
    LOGD("MuxServer: UpstreamPayload: Open frame received, cid: %u", cid);

    muxserver_tstate_t *ts       = tunnelGetState(t);
    muxserver_lstate_t *existing = muxFindChildByConnectionId(parent_ls, cid);
    if (existing != NULL)
    {
        if (atomicLogRateLimiterShouldLog(&ts->protocol_abuse_log_limiter, kMuxServerAdmissionLogIntervalMs))
        {
            LOGW("MuxServer: closing parent on duplicate Open cid %u", (unsigned int) cid);
        }
        muxserverHandleParentLoss(t, parent_l, true);
        return;
    }

    const wid_t wid = lineGetWID(parent_l);
    if (UNLIKELY(muxserverAdmissionClosedOnWorker(&ts->worker_states[wid])))
        return;

    if (parent_ls->children_count >= ts->limits.max_children)
    {
        rejectFreshOpen(
            t, parent_l, parent_ls, cid, "per-parent live-child limit reached", ts->max_live_children, false);
        return;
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
        rejectFreshOpen(
            t, parent_l, parent_ls, cid, "memory pressure gate is closed", admission.effective_ceiling, true);
        return;
    }
    if (! muxserverTryReserveLiveChildSlot(ts, admission.effective_ceiling))
    {
        rejectFreshOpen(t,
                        parent_l,
                        parent_ls,
                        cid,
                        admission.snapshot_status == kSystemMemorySnapshotFresh
                            ? "aggregate live-child limit reached"
                            : "memory-snapshot fallback live-child limit reached",
                        admission.effective_ceiling,
                        true);
        return;
    }

    if (UNLIKELY(! muxserverEnsureChildIdleTable(t, parent_l)))
    {
        muxserverReleaseLiveChildSlot(ts);
        rejectFreshOpen(
            t, parent_l, parent_ls, cid, "worker idle timer admission is closed", admission.effective_ceiling, true);
        return;
    }

    line_t *child_l = lineCreateForTunnel(t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child_l), IP_PROTO_TCP);
    muxserver_lstate_t *new_child_ls = lineGetState(child_l, t);
    muxserverLinestateInitialize(t, new_child_ls, child_l, true, cid);
    new_child_ls->child_slot_reserved = true;
    if (! muxserverArmChildIdle(t, new_child_ls) || ! muxJoinConnection(parent_ls, new_child_ls))
    {
        tunnelCloseFrom(t, child_l);
        rejectFreshOpen(t, parent_l, parent_ls, cid, "child registration refused", admission.effective_ceiling, true);
        return;
    }

    // Any inherited Pause follows Init on this service line. A reply
    // from Init already sees the writer gate installed by muxJoinConnection.
    lineRef(child_l);
    tunnelNextUpstreamInit(t, child_l);
    if (lineCanStartWork(child_l, t) && new_child_ls->parent == parent_ls)
        muxserverSyncChildSource(t, new_child_ls);
    lineUnref(child_l);
}
