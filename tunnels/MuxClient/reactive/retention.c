#include "structure.h"

#include "MuxCommon/reactive/retention.h"
#include "loggers/network_logger.h"

/* A blocked destination must leave parent reads open for its siblings.
 * FlowPause limits further production for this CID. Enforce the receive
 * budgets separately because committed Data can still reach this queue. */
static bool muxclientCloseChildForQueueLimit(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts,
                                             muxclient_lstate_t *parent_ls, muxclient_lstate_t *child_ls,
                                             const char *reason, size_t rejected_candidate_charge)
{
    const mux_cid_t cid           = child_ls->connection_id;
    const size_t    child_charge  = bufferqueueGetCharge(&child_ls->pending_child_data);
    const size_t    parent_charge = bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge;

    if (rejected_candidate_charge != 0)
    {
        LOGW("MuxClient: closing child cid %u because %s "
             "(child-retained-charge=%zu candidate-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             rejected_candidate_charge,
             parent_charge);
    }
    else
    {
        LOGW("MuxClient: closing child cid %u because %s "
             "(child-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             parent_charge);
    }

    /* Detach and destroy the child before submitting Close: a queued control
     * can cross high water and re-enter any producer during notification. */
    lineRef(parent_l);
    muxclientCloseChildKeepParent(t, ts, parent_l, parent_ls, child_ls, true);
    const bool parent_alive = lineIsAlive(parent_l) && ! parent_ls->parent_finishing;
    lineUnref(parent_l);
    return parent_alive;
}

/*
 * Return the actual largest queued child. Children remain in ownership-list
 * insertion order; replacing on an equal size makes the stable tie-break prefer
 * the oldest attached child.
 */
static muxclient_lstate_t *muxclientFindLargestQueuedChild(muxclient_lstate_t *parent_ls)
{
    muxclient_lstate_t *largest      = NULL;
    size_t              largest_size = 0;

    for (muxclient_lstate_t *child_ls = parent_ls->child_next; child_ls != NULL; child_ls = child_ls->child_next)
    {
        const size_t queued_charge = bufferqueueGetCharge(&child_ls->pending_child_data);
        if (queued_charge > 0 && queued_charge >= largest_size)
        {
            largest      = child_ls;
            largest_size = queued_charge;
        }
    }

    return largest;
}

/* Only pressure recovery scans children. Incoming assembly may require several
 * victims; every callback must leave a smaller total or this parent is closed. */
bool muxclientEnforceParentReceiveLimit(tunnel_t *t, line_t *parent_l)
{
    muxclient_tstate_t       *ts        = tunnelGetState(t);
    muxclient_lstate_t       *parent_ls = lineGetState(parent_l, t);
    muxclient_parent_state_t *state     = parent_ls->parent_state;
    if (state->receive_depth != 0 || state->receive_enforcing ||
        ! muxParentReceiveOverLimit(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                    state->read_stream,
                                    ts->parent_buffer_limit))
        return true;

    lineRef(parent_l);
    state->receive_enforcing = true;
    while (muxParentReceiveOverLimit(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                     state->read_stream,
                                     ts->parent_buffer_limit))
    {
        discard splicestreamCompact(state->read_stream);
        if (! muxParentReceiveOverLimit(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                        state->read_stream,
                                        ts->parent_buffer_limit))
            break;
        size_t  before = SIZE_MAX;
        discard muxTryParentReceiveCharge(
            bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge, state->read_stream, &before);
        muxclient_lstate_t *victim = muxclientFindLargestQueuedChild(parent_ls);
        if (victim == NULL)
        {
            LOGW("MuxClient: incoming assembly cannot fit parent receive limit (incoming=%zu children=%zu limit=%u)",
                 splicestreamCharge(state->read_stream),
                 bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                 ts->parent_buffer_limit);
            muxclientHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
        if (! muxclientCloseChildForQueueLimit(
                t, parent_l, ts, parent_ls, victim, "parent receive queue capacity reached its limit", 0))
        {
            lineUnref(parent_l);
            return false;
        }
        // Close may re-enter input, remove siblings, quiesce, or destroy this parent.
        if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
        {
            state->receive_enforcing = false;
            lineUnref(parent_l);
            return false;
        }
        size_t after;
        if (! muxTryParentReceiveCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                                        state->read_stream,
                                        &after) ||
            after >= before)
        {
            LOGW("MuxClient: parent receive pressure cleanup made no progress (limit=%u)", ts->parent_buffer_limit);
            muxclientHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
    }
    state->receive_enforcing = false;
    lineUnref(parent_l);
    return true;
}

bool muxclientQueueChildPayload(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts, muxclient_lstate_t *parent_ls,
                                muxclient_lstate_t *child_ls, sbuf_t *buf)
{
    assert(child_ls->close_state == kMuxClientChildCloseOpen);
    assert(child_ls->parent == parent_ls);

    buf = muxPrepareRetainedCandidate(lineGetBufferPool(parent_l), buf, true);

    const size_t candidate_charge  = sbufGetQueueCharge(buf);
    const bool child_add_overflows = bufferqueueGetCharge(&child_ls->pending_child_data) > SIZE_MAX - candidate_charge;
    const bool parent_add_overflows =
        bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge > SIZE_MAX - candidate_charge;
    if (UNLIKELY(child_add_overflows || parent_add_overflows ||
                 muxQueueChargeWouldReachLimit(
                     bufferqueueGetCharge(&child_ls->pending_child_data), candidate_charge, ts->child_buffer_limit)))
    {
        lineReuseBuffer(parent_l, buf);
        return muxclientCloseChildForQueueLimit(t,
                                                parent_l,
                                                ts,
                                                parent_ls,
                                                child_ls,
                                                child_add_overflows || parent_add_overflows
                                                    ? "retained queue-charge accounting cannot represent another entry"
                                                    : "another retained queue entry would reach its child limit",
                                                candidate_charge);
    }

    /* Admitted queue charge also bounds aggregate bytes and entries. The bound
     * accounting budget has no finite limits, so insertion cannot refuse. */
    buf = bufferqueuePushBack(&child_ls->pending_child_data, buf);
    assert(sbufGetQueueCharge(buf) == candidate_charge);
    if (child_ls->pressure)
        muxPressureQueue(&parent_ls->parent_state->pressure, &child_ls->pressure->child, &child_ls->pending_child_data);

    return muxclientEnforceParentReceiveLimit(t, parent_l);
}

static bool muxclientHandleChildBufferAfterDrain(tunnel_t *t, line_t *parent_l, muxclient_tstate_t *ts,
                                                 muxclient_lstate_t *parent_ls, line_t *child_l,
                                                 muxclient_lstate_t *child_ls)
{
    size_t pending_bytes = bufferqueueGetLength(&child_ls->pending_child_data);

    if (child_ls->close_state == kMuxClientChildCloseOpen && ! child_ls->paused && child_ls->flow_paused_sent &&
        pending_bytes < ts->child_buffer_resume_threshold)
    {
        return muxclientSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowResume);
    }

    return true;
}

muxclient_child_drain_result_t muxclientDrainAttachedChild(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls,
                                                           line_t *child_l, muxclient_lstate_t *child_ls)
{
    muxclient_tstate_t *ts = tunnelGetState(t);

    assert(child_ls->parent == parent_ls);
    assert(child_ls->close_state != kMuxClientChildCloseParentGoneDraining);

    if (child_ls->close_state == kMuxClientChildCloseOpen && muxclientDeferOpenChildInput(t, child_ls))
        return kMuxClientChildDrainBlocked;
    lineRef(parent_l);
    while (! child_ls->paused && bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&child_ls->pending_child_data);

        if (! lineCallWithRefWithBuf(child_l, tunnelPrevDownStreamPayload, t, buf))
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainChildGone;
        }

        if (! lineIsAlive(parent_l))
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainParentGone;
        }

        child_ls = lineGetState(child_l, t);
        if (child_ls->parent != parent_ls || child_ls->deferred_close.line != NULL)
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainParentGone;
        }

        if (child_ls->paused)
        {
            break;
        }

        if (! muxclientHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainParentGone;
        }
        if (child_ls->deferred_close.line != NULL)
        {
            lineUnref(parent_l);
            return kMuxClientChildDrainBlocked;
        }
    }

    if (! child_ls->paused && ! muxclientHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
    {
        lineUnref(parent_l);
        return kMuxClientChildDrainParentGone;
    }

    const muxclient_child_drain_result_t result = ! child_ls->paused && child_ls->deferred_close.line == NULL &&
                                                          bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
                                                      ? kMuxClientChildDrainReadyToFinish
                                                      : kMuxClientChildDrainBlocked;
    lineUnref(parent_l);
    return result;
}

void muxclientReactiveResumeInput(tunnel_t *t, muxclient_lstate_t *child_ls)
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
