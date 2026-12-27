#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelUpstreamResume(tunnel_t *t, line_t *child_l)
{
    muxclient_tstate_t *ts_shutdown = tunnelGetState(t);
    if (muxclientAdmissionClosedOnWorker(&ts_shutdown->worker_states[lineGetWID(child_l)]))
    {
        return;
    }

    muxclient_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);
    if (child_ls->binding)
    {
        muxReactiveSignal(child_ls, false);
        return;
    }
    if (child_ls->close_state == kMuxChildCloseParentGonePending ||
        child_ls->close_state == kMuxChildCloseParentGoneDraining)
    {
        muxclientSetDetachedPaused(t, child_ls, false);
        if (child_ls->close_state == kMuxChildCloseParentGoneDraining &&
            muxDrainPacked(child_ls, &ts_shutdown->memory_budget) == kMuxChildDrainReadyToFinish)
            tunnelCloseFrom(t, child_l);
        return;
    }
    if (child_ls->parent && child_ls->parent->parent_state->credit)
    {
        child_ls->paused = false;
        muxCreditSetPaused(child_ls->parent->parent_state->credit, child_ls->connection_id, false);
    }
}
