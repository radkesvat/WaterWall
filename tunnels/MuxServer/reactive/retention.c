#include "MuxServer/parent.h"

#include "MuxCommon/reactive/retention.h"
#include "loggers/network_logger.h"

/*
 * Queue pressure must not pause reads on the shared parent transport. Such a pause
 * blocks every child on the parent until the particular local child that caused it
 * starts draining again. Per-child FlowPause/FlowResume already asks the peer to stop
 * producing for that cid; the aggregate memory bound below protects the process
 * without turning one indefinitely blocked destination into a parent-wide stall.
 */
static bool muxserverCloseChildForQueueLimit(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                             muxserver_lstate_t *child_ls, const char *reason,
                                             size_t rejected_candidate_charge)
{
    const mux_cid_t cid           = child_ls->connection_id;
    const size_t    child_charge  = bufferqueueGetCharge(&child_ls->pending_child_data);
    const size_t    parent_charge = bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge;

    if (rejected_candidate_charge != 0)
    {
        LOGW("MuxServer: closing child cid %u because %s "
             "(child-retained-charge=%zu candidate-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             rejected_candidate_charge,
             parent_charge);
    }
    else
    {
        LOGW("MuxServer: closing child cid %u because %s "
             "(child-retained-charge=%zu parent-child-charge=%zu)",
             (unsigned int) cid,
             reason,
             child_charge,
             parent_charge);
    }

    /* Detach and destroy the child before submitting Close: a queued control
     * can cross high water and re-enter any producer during notification. */
    lineRef(parent_l);
    muxserverCloseChildKeepParent(t, parent_l, parent_ls, child_ls, true);
    const bool parent_alive = muxserverOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return parent_alive;
}

/*
 * Return the actual largest queued child. Children remain in ownership-list
 * insertion order; replacing on an equal size makes the stable tie-break prefer
 * the oldest attached child.
 */
static muxserver_lstate_t *muxserverFindLargestQueuedChild(muxserver_lstate_t *parent_ls)
{
    muxserver_lstate_t *largest      = NULL;
    size_t              largest_size = 0;

    for (muxserver_lstate_t *child_ls = parent_ls->child_next; child_ls != NULL; child_ls = child_ls->child_next)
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
bool muxserverEnforceParentReceiveLimit(tunnel_t *t, line_t *parent_l)
{
    muxserver_tstate_t       *ts        = tunnelGetState(t);
    muxserver_lstate_t       *parent_ls = lineGetState(parent_l, t);
    muxserver_parent_state_t *state     = parent_ls->parent_state;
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
        muxserver_lstate_t *victim = muxserverFindLargestQueuedChild(parent_ls);
        if (victim == NULL)
        {
            LOGW("MuxServer: incoming assembly cannot fit parent receive limit (incoming=%zu children=%zu limit=%u)",
                 splicestreamCharge(state->read_stream),
                 bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                 ts->parent_buffer_limit);
            muxserverHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
        if (! muxserverCloseChildForQueueLimit(
                t, parent_l, parent_ls, victim, "parent receive queue capacity reached its limit", 0))
        {
            lineUnref(parent_l);
            return false;
        }
        // Close may re-enter input, remove siblings, quiesce, or destroy this parent.
        if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]))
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
            LOGW("MuxServer: parent receive pressure cleanup made no progress (limit=%u)", ts->parent_buffer_limit);
            muxserverHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
    }
    state->receive_enforcing = false;
    lineUnref(parent_l);
    return true;
}

bool muxserverQueueChildPayload(tunnel_t *t, line_t *parent_l, muxserver_tstate_t *ts, muxserver_lstate_t *parent_ls,
                                muxserver_lstate_t *child_ls, sbuf_t *buf)
{
    assert(child_ls->close_state == kMuxServerChildCloseOpen);
    assert(child_ls->parent == parent_ls);

    buf = muxPrepareRetainedCandidate(lineGetBufferPool(parent_l), buf, true);

    const size_t candidate_charge  = sbufGetQueueCharge(buf);
    const bool   child_full        = muxQueueChargeWouldReachLimit(
        bufferqueueGetCharge(&child_ls->pending_child_data), candidate_charge, ts->child_buffer_limit);
    if (UNLIKELY(child_full || ! bufferqueueTryPushBack(&child_ls->pending_child_data, &buf)))
    {
        lineReuseBuffer(parent_l, buf);
        return muxserverCloseChildForQueueLimit(t,
                                                parent_l,
                                                parent_ls,
                                                child_ls,
                                                child_full
                                                    ? "another retained queue entry would reach its child limit"
                                                    : "another retained queue entry cannot fit the parent budget",
                                                candidate_charge);
    }
    assert(sbufGetQueueCharge(buf) == candidate_charge);
    if (child_ls->pressure)
        muxPressureQueue(&parent_ls->parent_state->pressure, &child_ls->pressure->child, &child_ls->pending_child_data);

    discard muxserverWaitForChildFeedback(t, child_ls);
    /* A delayed Init or a bounded burst can park a writable child
     * across worker turns. Throttle only this CID while that FIFO grows. */
    if (! child_ls->paused && ! child_ls->flow_paused_sent &&
        bufferqueueGetLength(&child_ls->pending_child_data) >= ts->child_buffer_resume_threshold)
    {
        if (! muxserverReactiveSendPause(t, parent_l, parent_ls, child_ls->l, child_ls))
            return muxserverParentActive(t, parent_l);
    }
    return muxserverEnforceParentReceiveLimit(t, parent_l);
}

static bool muxserverHandleChildBufferAfterDrain(tunnel_t *t, line_t *parent_l, muxserver_tstate_t *ts,
                                                 muxserver_lstate_t *parent_ls, line_t *child_l,
                                                 muxserver_lstate_t *child_ls)
{
    size_t pending_bytes = bufferqueueGetLength(&child_ls->pending_child_data);

    if (child_ls->close_state == kMuxServerChildCloseOpen && ! child_ls->paused && child_ls->flow_paused_sent &&
        pending_bytes < ts->child_buffer_resume_threshold)
    {
        if (! muxserverSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowResume))
            return false;
        /* The carrier callback can yield with a new child Pause still queued.
         * Keep the next byte charged until that feedback has settled. */
        discard muxserverWaitForChildFeedback(t, child_ls);
    }

    return true;
}

muxserver_child_drain_result_t muxserverDrainAttachedChild(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls,
                                                           line_t *child_l, muxserver_lstate_t *child_ls)
{
    muxserver_tstate_t *ts = tunnelGetState(t);

    assert(child_ls->parent == parent_ls);
    assert(child_ls->close_state != kMuxServerChildCloseParentGoneDraining);

    if (child_ls->paused || muxserverWaitForChildFeedback(t, child_ls))
        return kMuxServerChildDrainBlocked;
    /* Only the deferred owner callback can pop retained data. Finish and
     * Pause from that receiver wait for its return. Reconcile FlowResume
     * once even if we entered with an empty queue after the last write. */
    do
    {
        if (bufferqueueGetEntryCount(&child_ls->pending_child_data) != 0)
        {
            sbuf_t *buf = bufferqueuePopFront(&child_ls->pending_child_data);
            tunnelNextUpStreamPayload(t, child_l, buf);
            if (muxserverWaitForChildFeedback(t, child_ls))
                return kMuxServerChildDrainBlocked;
        }
        if (! muxserverHandleChildBufferAfterDrain(t, parent_l, ts, parent_ls, child_l, child_ls))
            return kMuxServerChildDrainParentGone;
        if (child_ls->deferred_close.line != NULL)
            return kMuxServerChildDrainBlocked;
    } while (bufferqueueGetEntryCount(&child_ls->pending_child_data) != 0);
    return kMuxServerChildDrainReadyToFinish;
}
