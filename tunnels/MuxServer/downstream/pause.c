#include "structure.h"

#include "loggers/network_logger.h"

void muxserverTunnelDownStreamPause(tunnel_t *t, line_t *child_l)
{
    muxserver_tstate_t *ts_shutdown = tunnelGetState(t);
    if (muxserverAdmissionClosedOnWorker(&ts_shutdown->worker_states[lineGetWID(child_l)]))
    {
        return;
    }

    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);

    if (child_ls->close_state == kMuxChildCloseParentGonePending ||
        child_ls->close_state == kMuxChildCloseParentGoneDraining)
    {
        muxserverSetDetachedPaused(t, child_ls, true);
        return;
    }

    child_ls->paused = true;
    if (child_ls->close_state != kMuxChildCloseOpen)
    {
        return;
    }

    muxserver_lstate_t *parent_ls = child_ls->parent;
    if (parent_ls->parent_finishing)
    {
        return;
    }

    if (parent_ls->parent_state->credit != NULL)
        muxCreditSetPaused(parent_ls->parent_state->credit, child_ls->connection_id, true);
    else
        discard muxReactiveSendPause(t, parent_ls->l, parent_ls, child_l, child_ls);
}
