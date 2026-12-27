#include "structure.h"

#include "loggers/network_logger.h"

void muxserverTunnelDownstreamPause(tunnel_t *t, line_t *child_l)
{
    muxserver_tstate_t *ts_shutdown = tunnelGetState(t);
    if (muxserverAdmissionClosedOnWorker(&ts_shutdown->worker_states[lineGetWID(child_l)]))
    {
        return;
    }

    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);

    if (child_ls->binding)
    {
        muxReactiveSignal(child_ls, true);
        return;
    }
    if (child_ls->close_state == kMuxChildCloseParentGonePending ||
        child_ls->close_state == kMuxChildCloseParentGoneDraining)
    {
        muxserverSetDetachedPaused(t, child_ls, true);
        return;
    }
    if (child_ls->parent && child_ls->parent->parent_state->credit)
    {
        child_ls->paused = true;
        muxCreditSetPaused(child_ls->parent->parent_state->credit, child_ls->connection_id, true);
    }
}
