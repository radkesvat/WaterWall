#include "MuxCommon/mux_line.h"

#include "MuxCommon/reactive/retention.h"
#include "loggers/network_logger.h"

/* Do not stop the shared carrier. Close this CID before dispatching its
 * Close control, which can publish new pressure on its siblings. */
static bool closeChildForLimit(mux_line_t *child, const char *reason, size_t candidate)
{
    tunnel_t   *t       = child->t;
    mux_line_t *parent  = child->parent;
    line_t     *carrier = parent->l;
    LOGW("Mux: closing child cid %u because %s "
         "(child-retained-charge=%zu candidate-retained-charge=%zu parent-child-charge=%zu)",
         child->connection_id,
         reason,
         bufferqueueGetCharge(&child->pending_child_data),
         candidate,
         bufferbudgetGetUsage(&parent->parent_state->child_queue_budget).charge);
    lineRef(carrier);
    child->role->close(t, child->l);
    const bool alive = muxOutputParent(t, carrier) != NULL;
    lineUnref(carrier);
    return alive;
}

static mux_line_t *largestQueue(mux_line_t *parent)
{
    mux_line_t *largest = NULL;
    size_t      maximum = 0;
    for (mux_line_t *child = parent->child_next; child; child = child->child_next)
    {
        const size_t charge = bufferqueueGetCharge(&child->pending_child_data);
        if (charge && charge >= maximum) // Replace on ties to choose the oldest.
        {
            largest = child;
            maximum = charge;
        }
    }
    return largest;
}

static size_t receiveCharge(const mux_parent_state_t *state)
{
    return bufferbudgetGetUsage(&state->child_queue_budget).charge;
}

/* Enforce after processing ready bytes and complete controls. A callback
 * can detach the victim or its siblings, retire the carrier or quiesce. */
bool muxEnforceParentReceiveLimit(tunnel_t *t, line_t *carrier)
{
    mux_line_t         *parent = lineGetState(carrier, t);
    mux_parent_state_t *state  = parent->parent_state;
    const size_t        limit  = state->limits->parent_buffer_limit;
    if (state->receive_depth || state->receive_enforcing ||
        ! muxParentReceiveOverLimit(receiveCharge(state), state->read_stream, limit))
        return true;

    lineRef(carrier);
    state->receive_enforcing = true;
    while (muxParentReceiveOverLimit(receiveCharge(state), state->read_stream, limit))
    {
        discard splicestreamCompact(state->read_stream);
        if (! muxParentReceiveOverLimit(receiveCharge(state), state->read_stream, limit))
            break;
        size_t      before = SIZE_MAX;
        discard     muxTryParentReceiveCharge(receiveCharge(state), state->read_stream, &before);
        mux_line_t *victim = largestQueue(parent);
        if (! victim)
        {
            LOGW("Mux: incoming assembly cannot fit parent receive limit (incoming=%zu children=%zu limit=%zu)",
                 splicestreamCharge(state->read_stream),
                 receiveCharge(state),
                 limit);
            parent->role->loss(t, carrier, true);
            lineUnref(carrier);
            return false;
        }
        if (! closeChildForLimit(victim, "parent receive queue capacity reached its limit", 0))
        {
            lineUnref(carrier);
            return false;
        }
        if (state->deferred->quiesced)
        {
            state->receive_enforcing = false;
            lineUnref(carrier);
            return false;
        }
        size_t after;
        if (! muxTryParentReceiveCharge(receiveCharge(state), state->read_stream, &after) || after >= before)
        {
            LOGW("Mux: parent receive pressure cleanup made no progress (limit=%zu)", limit);
            parent->role->loss(t, carrier, true);
            lineUnref(carrier);
            return false;
        }
    }
    state->receive_enforcing = false;
    lineUnref(carrier);
    return true;
}

static void childReady(void *userdata)
{
    mux_line_t *child = userdata;
    muxCancelWait(&child->handoff);
    if (lineCanStartWork(child->l, child->t))
        child->role->defer(child->t, child);
}

/* Ordinary queued feedback clears at a worker boundary. A parked
 * delivery waits for its own direction, without polling the worker or
 * blocking replies, other CIDs or the carrier's control frames. */
static bool waitForChild(mux_line_t *child)
{
    if (child->paused || child->deferred_close.line || child->handoff)
        return true;

    line_t    *line     = child->l;
    const bool upstream = child->role->orientation == kMuxChildrenTowardNext;
    if (! tunnelDispatchHasRunnableEntries(line))
    {
        if (tunnelPayloadPending(line, upstream))
        {
            child->handoff = memoryAllocateZero(sizeof(*child->handoff));
            if (! tunnelAfterPayload(line, upstream, child->handoff, childReady, child))
                muxCancelWait(&child->handoff); // The inventory still owns shutdown.
            return true;
        }
        if (! bufferqueueGetEntryCount(&child->pending_child_data) || tunnelDispatchCanStartBatch(line))
            return false;
    }
    child->role->defer(child->t, child);
    return true;
}

bool muxQueueChildPayload(mux_line_t *child, sbuf_t *buf)
{
    assert(child->close_state == kMuxChildCloseOpen && child->parent);
    tunnel_t           *t       = child->t;
    mux_line_t         *parent  = child->parent;
    line_t             *carrier = parent->l;
    mux_parent_state_t *state   = parent->parent_state;
    buffer_queue_t     *queue   = &child->pending_child_data;
    buf                         = muxPrepareQueuedPayload(lineGetBufferPool(carrier), buf);
    const size_t cost           = sbufGetQueueCharge(buf);
    const bool   full =
        muxQueueChargeWouldReachLimit(bufferqueueGetCharge(queue), cost, state->limits->child_buffer_limit);
    if (UNLIKELY(full || ! bufferqueueTryPushBack(queue, &buf)))
    {
        lineReuseBuffer(carrier, buf);
        return closeChildForLimit(child,
                                  full ? "another retained queue entry would reach its child limit"
                                       : "another retained queue entry cannot fit the parent budget",
                                  cost);
    }
    if (child->pressure)
        muxPressureQueue(&state->pressure, &child->pressure->child, queue);

    if (! waitForChild(child))
        child->role->defer(t, child);
    if (! child->paused && ! child->flow_paused_sent &&
        bufferqueueGetLength(queue) >= state->limits->child_buffer_resume_threshold)
    {
        if (! muxReactiveSendPause(t, carrier, parent, child->l, child))
            return muxParentActive(t, carrier);
    }
    return muxEnforceParentReceiveLimit(t, carrier);
}

/* A nonempty drain runs only on the deferred owner turn. Pressure and
 * close from this child must wait for that callback to return. */
mux_child_drain_result_t muxDrainChild(mux_line_t *child, mux_memory_budget_t *detached)
{
    assert((child->parent == NULL) == (detached != NULL));
    if (waitForChild(child))
        return kMuxChildDrainBlocked;

    buffer_queue_t *queue   = &child->pending_child_data;
    size_t          bytes   = 0;
    unsigned        entries = 0;
    do
    {
        if (bufferqueueGetEntryCount(queue))
        {
            if (muxTurnFull(bytes, entries))
            {
                child->role->defer(child->t, child);
                return kMuxChildDrainBlocked;
            }
            sbuf_t *buf = detached ? muxDetachedQueuePop(detached, queue) : bufferqueuePopFront(queue);
            ++entries;
            bytes += sbufGetLength(buf);
            muxHandoff(child->t, child->l, child->role->orientation == kMuxChildrenTowardNext, buf);
            if (waitForChild(child))
                return kMuxChildDrainBlocked;
        }

        /* Check again even after the last write. FlowResume itself can
         * publish another Pause before the following child handoff. */
        if (child->close_state == kMuxChildCloseOpen && child->flow_paused_sent &&
            bufferqueueGetLength(queue) < child->parent->parent_state->limits->child_buffer_resume_threshold)
        {
            if (! muxSendControlFrame(
                    child->t, child->parent->l, child->parent, child->l, child->connection_id, kMuxFlagFlowResume))
                return kMuxChildDrainParentGone;
            if (waitForChild(child))
                return kMuxChildDrainBlocked;
        }
    } while (bufferqueueGetEntryCount(queue));
    return kMuxChildDrainReadyToFinish;
}
