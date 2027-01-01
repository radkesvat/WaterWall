#include "structure.h"

#include "loggers/network_logger.h"

void muxserverTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    muxserver_tstate_t *ts = tunnelGetState(t);
    if (UNLIKELY(atomicLoadRelaxed(&ts->live_children_count) != 0))
    {
        LOGF("MuxServer: stop observed %u live child reservation(s)",
             (unsigned int) atomicLoadRelaxed(&ts->live_children_count));
        abortProgramNow(1);
    }
}

void muxserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    muxserver_tstate_t *ts = tunnelGetState(t);
    if (UNLIKELY(wid >= ts->workers_count))
    {
        LOGF("MuxServer: invalid worker %d during child idle-table quiescence", (int) wid);
        abortProgramNow(1);
    }
    muxCreditQuiesce(&ts->worker_states[wid].credit);
    local_idle_table_t *table = ts->worker_states[wid].child_idle_table;
    if (table != NULL)
    {
        localidletableQuiesce(table);
    }
}

void muxserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard             context;
    muxserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);

    muxserver_worker_state_t      *worker_state = &ts->worker_states[wid];
    muxDeferredClosesStop(&worker_state->credit.detached.closes);
    if (worker_state->child_idle_table != NULL)
    {
        localidletableDrainItems(worker_state->child_idle_table);
    }
    muxCreditDrainSessions(&worker_state->credit);

    muxDetachedCheck(&worker_state->credit.detached);

    if (worker_state->child_idle_table != NULL)
    {
        if (UNLIKELY(localidletableGetItemCount(worker_state->child_idle_table) != 0))
        {
            LOGF("MuxServer: worker %d stopped with %zu child idle item(s)",
                 (int) wid,
                 localidletableGetItemCount(worker_state->child_idle_table));
            abortProgramNow(1);
        }
        localidletableDestroy(worker_state->child_idle_table);
        worker_state->child_idle_table = NULL;
    }
}
