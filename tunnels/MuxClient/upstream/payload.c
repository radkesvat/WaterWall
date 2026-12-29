#include "structure.h"

input_result_t muxclientTunnelUpstreamPayload(tunnel_t *t, line_t *child_l, input_t *input)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    // Neighbours may flush final bytes before Finish, even after MUX worker drain.
    if (UNLIKELY(muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child_l)])))
    {
        inputDrop(input);
        return kInputReady;
    }
    muxclient_lstate_t *child_ls = lineGetState(child_l, t);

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

    if (child_ls->parent->parent_state->credit != NULL)
    {
        muxCreditSend(child_ls->parent->parent_state->credit, child_ls->connection_id, inputTake(input));
        return kInputReady;
    }

    return muxReactiveWrite(child_ls, input);
}
