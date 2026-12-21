#include "structure.h"

#include "loggers/network_logger.h"

void muxserverTunnelDownStreamResume(tunnel_t *t, line_t *child_l)
{
    muxserver_tstate_t *ts_shutdown = tunnelGetState(t);
    if (muxserverAdmissionClosedOnWorker(&ts_shutdown->worker_states[lineGetWID(child_l)]))
    {
        return;
    }

    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);

    if (child_ls->close_state == kMuxChildCloseLocalPending)
        return;
    if (child_ls->close_state == kMuxChildCloseParentGonePending ||
        child_ls->close_state == kMuxChildCloseParentGoneDraining)
        muxserverSetDetachedPaused(t, child_ls, false);
    else
    {
        child_ls->paused = false;
        if (child_ls->parent->parent_state->credit != NULL)
        {
            muxCreditSetPaused(child_ls->parent->parent_state->credit, child_ls->connection_id, false);
            return;
        }
    }
    if (child_ls->close_state == kMuxChildCloseParentGonePending || muxserverDeferChildDelivery(t, child_ls))
        return;
    muxserverDeliverChildData(t, child_ls);
}

void muxserverDeliverChildData(tunnel_t *t, muxserver_lstate_t *child_ls)
{
    assert(! child_ls->paused && child_ls->deferred_close.line == NULL);
    line_t *child_l = child_ls->l;
    if (child_ls->close_state == kMuxChildCloseParentGoneDraining)
    {
        muxserver_tstate_t      *ts     = tunnelGetState(t);
        mux_child_drain_result_t result = muxDrainChild(child_ls, &ts->memory_budget);
        if (result == kMuxChildDrainReadyToFinish)
        {
            muxserverFinalizeDetachedChild(t, child_l, child_ls);
        }
        return;
    }

    muxserver_lstate_t *parent_ls = child_ls->parent;
    if (parent_ls->parent_finishing)
    {
        return;
    }

    if (child_ls->close_state == kMuxChildClosePeerDraining)
    {
        discard muxserverAdvancePeerClose(t, parent_ls->l, child_ls);
        return;
    }
    mux_child_drain_result_t result = muxDrainChild(child_ls, NULL);
    if (result == kMuxChildDrainReadyToFinish)
    {
        muxDeliverKeptChildData(
            parent_ls, child_ls->connection_id, ((muxserver_tstate_t *) tunnelGetState(t))->keepalive);
    }
}
