#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelUpStreamResume(tunnel_t *t, line_t *child_l)
{
    muxclient_tstate_t *ts_shutdown = tunnelGetState(t);
    if (muxclientAdmissionClosedOnWorker(&ts_shutdown->worker_states[lineGetWID(child_l)]))
    {
        return;
    }

    muxclient_lstate_t *child_ls = lineGetState(child_l, t);

    assert(child_ls->is_child);

    if (child_ls->close_state == kMuxChildCloseParentGonePending)
    {
        muxclientSetDetachedPaused(t, child_ls, false);
        return;
    }
    if (child_ls->close_state == kMuxChildCloseLocalPending)
        return;

    if (child_ls->close_state == kMuxChildCloseParentGoneDraining)
    {
        muxclientSetDetachedPaused(t, child_ls, false);
        mux_child_drain_result_t result = muxDrainChild(child_ls, &ts_shutdown->memory_budget);
        if (result == kMuxChildDrainReadyToFinish)
        {
            muxclientFinalizeDetachedChild(t, child_l, child_ls);
        }
        return;
    }

    child_ls->paused              = false;
    child_ls->opening_pause_pending = false;
    muxclient_lstate_t *parent_ls = child_ls->parent;
    if (parent_ls == NULL)
        return;
    if (parent_ls->parent_state->credit != NULL)
    {
        muxCreditSetPaused(parent_ls->parent_state->credit, child_ls->connection_id, false);
        return;
    }
    if (parent_ls->parent_finishing || ! child_ls->open_frame_submitted)
    {
        return;
    }

    if (child_ls->close_state == kMuxChildClosePeerDraining)
    {
        discard muxclientAdvancePeerClose(t, parent_ls->l, child_ls);
        return;
    }

    muxclientReactiveResumeInput(t, child_ls);
}

void muxclientReactiveResumeInput(tunnel_t *t, muxclient_lstate_t *child_ls)
{
    if (muxclientDeferOpenChildInput(t, child_ls))
        return;
    muxclient_lstate_t      *parent_ls = child_ls->parent;
    mux_child_drain_result_t result    = muxDrainChild(child_ls, NULL);
    if (result != kMuxChildDrainReadyToFinish)
        return;
    if (child_ls->close_state == kMuxChildClosePeerDraining)
        discard muxclientAdvancePeerClose(t, parent_ls->l, child_ls);
    else
        muxDeliverKeptChildData(
            parent_ls, child_ls->connection_id, ((muxclient_tstate_t *) tunnelGetState(t))->keepalive);
}
