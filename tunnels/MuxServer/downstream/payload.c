#include "structure.h"

input_result_t muxserverTunnelDownstreamPayload(tunnel_t *t, line_t *child_l, input_t *input)
{
    muxserver_lstate_t *child_ls = lineGetState(child_l, t);

    if (! child_ls->is_child)
    {
        muxReactiveDeliver(child_ls, inputTake(input));
        return kInputReady;
    }

    if (UNLIKELY(child_ls->close_state != kMuxChildCloseOpen))
    {
        inputDrop(input);
        return kInputReady;
    }

    assert(child_ls->parent != NULL);
    if (UNLIKELY(! muxParentActive(t, child_ls->parent->l)))
    {
        inputDrop(input);
        return kInputReady;
    }

    if (! child_ls->parent->parent_state->credit)
        return muxReactiveWrite(child_ls, input);

    sbuf_t *buf = inputTake(input);
    if (sbufGetLength(buf) != 0 && child_ls->child_slot_reserved)
    {
        muxserverRefreshChildIdle(t, child_ls);
    }
    muxCreditSend(child_ls->parent->parent_state->credit, child_ls->connection_id, buf);
    return kInputReady;
}
