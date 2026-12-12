#include "structure.h"

void muxclientTunnelUpStreamPayload(tunnel_t *t, line_t *child_l, sbuf_t *buf)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    // Neighbours may flush final bytes before Finish, even after MUX worker drain.
    if (UNLIKELY(muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(child_l)])))
    {
        lineReuseBuffer(child_l, buf);
        return;
    }
    muxclient_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);

    if (UNLIKELY(child_ls->close_state != kMuxClientChildCloseOpen))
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

    if (child_ls->parent->parent_state->credit != NULL)
    {
        muxCreditSend(child_ls->parent->parent_state->credit, child_ls->connection_id, buf);
        return;
    }

    muxclientReactiveSend(t, child_l, child_ls, buf);
}
