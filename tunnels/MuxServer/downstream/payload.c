#include "structure.h"

void muxserverTunnelDownstreamPayload(tunnel_t *t, line_t *child_l, sbuf_t *buf)
{
    muxserver_tstate_t *ts = tunnelGetState(t);
    // Neighbours may flush final bytes before Finish while this worker is draining.
    if (UNLIKELY(muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child_l)])))
    {
        lineReuseBuffer(child_l, buf);
        return;
    }
    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    if (! child_ls->is_child)
    {
        muxReactiveDeliver(child_ls, buf);
        return;
    }

    if (UNLIKELY(child_ls->close_state != kMuxChildCloseOpen))
    {
        lineReuseBuffer(child_l, buf);
        return;
    }

    assert(child_ls->parent != NULL);
    if (UNLIKELY(! muxParentActive(t, child_ls->parent->l)))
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
        muxReactiveSend(child_ls, buf);
}
