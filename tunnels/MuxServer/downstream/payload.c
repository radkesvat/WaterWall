#include "structure.h"

void muxserverTunnelDownStreamPayload(tunnel_t *t, line_t *child_l, sbuf_t *buf)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    // Neighbours may flush final bytes before Finish while this worker is draining.
    if (UNLIKELY(muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child_l)])))
    {
        lineReuseBuffer(child_l, buf);
        return;
    }
    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);

    if (UNLIKELY(child_ls->close_state != kMuxServerChildCloseOpen))
    {
        lineReuseBuffer(child_l, buf);
        return;
    }

    assert(child_ls->parent != NULL);
    if (UNLIKELY(child_ls->parent->parent_finishing))
    {
        lineReuseBuffer(child_l, buf);
        return;
    }

    if (sbufGetLength(buf) != 0 && child_ls->child_slot_reserved)
    {
        muxserverRefreshChildIdle(t, child_ls);
    }
    if (child_ls->parent->parent_state->credit != NULL)
        muxCreditSend(child_ls->parent->parent_state->credit, child_ls->connection_id, buf);
    else
        muxserverReactiveSend(t, child_l, child_ls, buf);
}
