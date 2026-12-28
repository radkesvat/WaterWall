#include "structure.h"

input_result_t muxserverTunnelDownstreamPayload(tunnel_t *t, line_t *child_l, input_t *input)
{
    sbuf_t             *buf = inputTake(input);
    muxserver_tstate_t *ts = tunnelGetState(t);
    // Neighbours may flush final bytes before Finish while this worker is draining.
    if (UNLIKELY(muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child_l)])))
    {
        lineReuseBuffer(child_l, buf);
        return kInputReady;
    }
    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    if (! child_ls->is_child)
    {
        muxReactiveDeliver(child_ls, buf);
        return kInputReady;
    }

    if (UNLIKELY(child_ls->close_state != kMuxChildCloseOpen))
    {
        lineReuseBuffer(child_l, buf);
        return kInputReady;
    }

    assert(child_ls->parent != NULL);
    if (UNLIKELY(! muxParentActive(t, child_ls->parent->l)))
    {
        lineReuseBuffer(child_l, buf);
        return kInputReady;
    }

    if (sbufGetLength(buf) != 0 && child_ls->child_slot_reserved)
    {
        muxserverRefreshChildIdle(t, child_ls);
    }
    if (child_ls->parent->parent_state->credit != NULL)
        muxCreditSend(child_ls->parent->parent_state->credit, child_ls->connection_id, buf);
    else
        muxReactiveSend(child_ls, buf);
    return kInputReady;
}
