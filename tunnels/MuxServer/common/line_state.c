#include "structure.h"

#include "loggers/network_logger.h"

static void muxserverCloseFromProtocol(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    muxserverCloseChildKeepParent(t, child->parent->l, child->parent, child, true);
}

static void muxserverChildActivity(tunnel_t *t, line_t *child_l)
{
    muxserver_lstate_t *child = lineGetState(child_l, t);
    if (child->child_slot_reserved)
        muxserverRefreshChildIdle(t, child);
}

static const mux_role_t muxserverRole = {
    .orientation = kMuxChildrenTowardNext,
    .defer       = muxserverDeferChild,
    .sync        = muxserverSyncChildSource,
    .loss        = muxserverHandleParentLoss,
    .close       = muxserverCloseFromProtocol,
    .defer_input = muxserverDeferChildDelivery,
    .peer_close  = muxserverAdvancePeerClose,
    .activity    = muxserverChildActivity,
    .open        = muxserverOpenChild,
};

void muxserverLinestateInitialize(tunnel_t *t, muxserver_lstate_t *ls, line_t *l, bool is_child,
                                  mux_cid_t connection_id)
{
    muxserver_tstate_t       *ts     = tunnelGetState(t);
    muxserver_worker_state_t *worker = &ts->worker_states[lineGetWID(l)];
    *ls                              = (mux_line_t) {.t                    = t,
                                                     .l                    = l,
                                                     .role                 = &muxserverRole,
                                                     .connection_id        = connection_id,
                                                     .is_child             = is_child,
                                                     .open_frame_submitted = true};
    muxInitLine(ls,
                &ts->limits,
                &ts->memory_budget,
                &worker->deferred_closes,
                ts->flow_control == kMuxCredit,
                ts->log_main_line_stats ? &worker->pressure_generation : NULL);
    if (is_child)
        return;
    ls->parent_state->rejection_bucket.tokens = kMuxServerRejectedOpenBurst;
    if (ts->flow_control == kMuxCredit)
        muxInitCredit(
            ls, &worker->credit, &ts->memory_budget, &worker->close_depth, ts->keepalive, ts->adaptive_window);
}

void muxserverLinestateDestroy(tunnel_t *t, muxserver_lstate_t *ls)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    if (ls->is_child)
    {
        muxserver_worker_state_t *worker = muxserverGetWorkerState(t, ls->l);
        muxDeferredCloseRemove(&worker->deferred_closes, &ls->deferred_close);
        if (UNLIKELY(ls->detached_registered || ls->detached_prev || ls->detached_next))
        {
            LOGF("MuxServer: destroying a child still registered as detached");
            abortProgramNow(1);
        }
        if (ls->child_idle_item)
        {
            if (UNLIKELY(! worker->child_idle_table ||
                         ! localidletableRemoveIdleItem(worker->child_idle_table, ls->child_idle_item)))
            {
                LOGF("MuxServer: child idle item was absent during line-state destruction");
                abortProgramNow(1);
            }
        }
        if (ls->child_slot_reserved)
            muxserverReleaseLiveChildSlot(ts);
    }
    muxDestroyLine(ls, &ts->memory_budget);
}
