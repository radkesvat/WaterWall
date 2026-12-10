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

    if (child_ls->close_state == kMuxClientChildCloseParentGonePending)
    {
        muxclientSetDetachedPaused(t, child_ls, false);
        return;
    }
    if (child_ls->close_state == kMuxClientChildCloseLocalPending)
        return;

    if (child_ls->close_state == kMuxClientChildCloseParentGoneDraining)
    {
        muxclientSetDetachedPaused(t, child_ls, false);
        muxclient_child_drain_result_t result = muxclientDrainDetachedChild(t, child_l, child_ls);
        if (result == kMuxClientChildDrainReadyToFinish)
        {
            muxclientFinalizeDetachedChild(t, child_l, child_ls);
        }
        return;
    }

    child_ls->paused              = false;
    muxclient_lstate_t *parent_ls = child_ls->parent;
    if (parent_ls->parent_finishing || ! child_ls->open_frame_submitted)
    {
        return;
    }

    if (child_ls->close_state == kMuxClientChildClosePeerDraining)
    {
        discard muxclientAdvancePeerClose(t, parent_ls->l, ts_shutdown, parent_ls, child_ls);
        return;
    }

    muxclientResumeAttachedInput(t, child_ls);
}

void muxclientResumeAttachedInput(tunnel_t *t, muxclient_lstate_t *child_ls)
{
    muxclient_lstate_t            *parent_ls = child_ls->parent;
    muxclient_child_drain_result_t result =
        muxclientDrainAttachedChild(t, parent_ls->l, parent_ls, child_ls->l, child_ls);
    if (result != kMuxClientChildDrainReadyToFinish)
        return;
    if (child_ls->close_state == kMuxClientChildClosePeerDraining)
        discard muxclientAdvancePeerClose(t, parent_ls->l, tunnelGetState(t), parent_ls, child_ls);
    else
        muxclientDeliverKeptChildData(t, parent_ls->l, child_ls);
}
