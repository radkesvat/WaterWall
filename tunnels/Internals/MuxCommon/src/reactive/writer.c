#include "MuxCommon/mux_line.h"

#include "MuxCommon/reactive/encode.h"
#include "loggers/network_logger.h"

/* There is at most one capacity waiter per child. A selected delivery
 * retains its place until entry, cancellation or failure, even if a
 * required control uses its space while the worker is yielding. */
struct mux_writer_wait_s
{
    mux_writer_wait_t     *prev, *next;
    mux_line_t            *child;
    tunnel_payload_plan_t  plan;
    bool                   empty;
    bool                   selected;
};

static tunnel_readiness_t capacity(const mux_line_t *parent, const tunnel_payload_plan_t *plan)
{
    const mux_parent_state_t *state = parent->parent_state;
    const size_t              used  = muxOutputCharge(&state->output);
    if (used <= state->limits->parent_write_limit && plan->charge <= state->limits->parent_write_limit - used)
        return kPayloadReady;
    // A receiver waiting for the rest of a header cannot release storage
    // until another frame arrives. Park only if earlier work can drain.
    return lineDrainableCost(parent->l, state->output.upstream).charge ? kPayloadBlocked : kPayloadImpossible;
}

static bool measure(const mux_line_t *parent, const mux_encoding_t *geometry, tunnel_payload_plan_t *plan)
{
    const size_t record = tunnelQueuedEventSize();
    plan->charge        = geometry->charge;
    plan->slots         = geometry->slots;
    if (! muxOutputFits(0, plan->charge, plan->slots, record, parent->parent_state->limits->parent_write_limit))
    {
        plan->reason = kMuxEncodeLimit;
        return false;
    }
    plan->charge += plan->slots * record;
    return true;
}

static mux_writer_wait_t *firstEligible(const mux_line_t *parent)
{
    const mux_parent_state_t *state = parent->parent_state;
    for (mux_writer_wait_t *wait = state->writer_head; wait; wait = wait->next)
    {
        const mux_line_t *child = wait->child;
        if (wait->empty)
        {
            if (tunnelFinishIsDeferred(child->t, child->l))
                return wait;
            continue;
        }
        if (! state->output.sources_throttled && ! child->child_flow.peer_flow_paused &&
            ! child->child_flow.parent_write_paused && lineCanStartWork(child->l, child->t))
            return wait;
    }
    return NULL;
}

static tunnel_readiness_t check(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    const mux_line_t *child  = lineGetState(line, t);
    if (! child->is_child)
    {
        // This is the encoded head on the carrier. Leave it in WW until
        // the next hop is writable, even if it paused on the previous frame.
        const bool                up    = muxToCarrierUpstream(child);
        const mux_parent_state_t *state = child->parent_state;
        // A writable low-water crossing belongs to the oldest held
        // producer before the next frame leaves the carrier.
        if (state->local_holds.head && muxOutputBacklog(&state->output) <= state->limits->parent_write_resume_threshold)
            return kPayloadBlocked;
        return tunnelConsumerPaused(t, line, up) || tunnelNeighborPayloadBlocked(t, line, up) ? kPayloadBlocked
                                                                                              : kPayloadReady;
    }
    const mux_line_t *parent = child->parent;
    if (! parent || child->close_state != kMuxChildCloseOpen)
        return kPayloadImpossible;
    // The readiness probe cannot initiate carrier teardown. The park
    // hook checks again with muxParentActive after WW owns the event.
    if (! lineCanStartWork(parent->l, t) || parent->parent_finishing || parent->parent_state->deferred->quiesced ||
        ! tunnelOutputOpen(t, parent->l, muxToCarrierUpstream(parent)))
        return kPayloadBlocked; // Parent teardown discards obsolete reverse input.

    const mux_parent_state_t *state = parent->parent_state;
    // A sibling or control can close the shared gate while this
    // producer is idle. Stop it before committing its next delivery.
    if (state->output.sources_throttled || child->child_flow.peer_flow_paused || child->child_flow.parent_write_paused)
        return kPayloadBlocked;
    mux_encoding_t geometry;
    plan->reason = muxMeasureEncoding(lineGetBufferPool(line), buf, ! child->open_frame_submitted, &geometry);
    if (plan->reason != kMuxEncodeSuccess)
        return kPayloadImpossible;
    if (! measure(parent, &geometry, plan))
        return kPayloadImpossible;
    const mux_writer_wait_t *first = firstEligible(parent);
    if (first && first->child != child)
        return kPayloadBlocked;
    const tunnel_readiness_t ready = capacity(parent, plan);
    if (ready == kPayloadImpossible)
        plan->reason = kMuxEncodeLimit;
    return ready;
}

void muxReactiveWakeWriter(mux_line_t *parent)
{
    if (! muxParentActive(parent->t, parent->l))
        return;
    mux_writer_wait_t *wait = firstEligible(parent);
    if (! wait || wait->selected || capacity(parent, &wait->plan) == kPayloadBlocked)
        return;
    wait->selected    = true;
    mux_line_t *child = wait->child;
    if (wait->empty)
    {
        if (! tunnelRequestTurn(child->t, child->l, muxToCarrierUpstream(parent), true))
            tunnelFailLine(child->t, child->l);
        return;
    }
    tunnelWakePayload(child->t, child->l, muxToCarrierUpstream(parent));
}

static void queueWriter(mux_line_t *child, const tunnel_payload_plan_t *plan, bool empty)
{
    mux_parent_state_t *state = child->parent->parent_state;
    mux_writer_wait_t  *wait  = child->writer;
    if (! wait)
    {
        wait        = memoryAllocateZero(sizeof(*wait));
        wait->child = child;
        wait->empty = empty;
        wait->prev  = state->writer_tail;
        if (wait->prev)
            wait->prev->next = wait;
        else
            state->writer_head = wait;
        state->writer_tail = wait;
        child->writer      = wait;
    }
    assert(wait->empty == empty);
    wait->plan     = *plan;
    wait->selected = false;
}

void muxReactiveForgetWriter(mux_line_t *child)
{
    mux_writer_wait_t *wait = child->writer;
    if (! wait)
        return;
    mux_parent_state_t *state = child->parent->parent_state;
    if (wait->prev)
        wait->prev->next = wait->next;
    else
        state->writer_head = wait->next;
    if (wait->next)
        wait->next->prev = wait->prev;
    else
        state->writer_tail = wait->prev;
    if (wait->empty)
        tunnelCancelNotify(child->t, child->l, muxToCarrierUpstream(child->parent), kNotifyTurn);
    child->child_flow.capacity_paused = false;
    child->writer                     = NULL;
    memoryFree(wait);
}

void muxReactivePeerPressure(mux_line_t *child, bool paused)
{
    child->child_flow.peer_flow_paused = paused;
    muxReactiveSyncSource(child);
}

void muxReactiveSyncSource(mux_line_t *child)
{
    mux_line_t *parent = child->parent;
    if (! parent || child->close_state != kMuxChildCloseOpen || ! lineCanStartWork(child->l, child->t) ||
        ! muxParentActive(child->t, parent->l))
        return;

    const bool        upstream = muxToCarrierUpstream(parent);
    mux_child_flow_t *flow     = &child->child_flow;
    // Another writer may already have filled the carrier.
    if (parent->parent_state->output.sources_throttled)
        muxHoldAdd(&parent->parent_state->local_holds, flow);
    muxReactiveWakeWriter(parent);
    // Capacity already gates its own handoff. Only a peer or high-water
    // hold should also stop input at this slot.
    if (flow->peer_flow_paused || flow->parent_write_paused)
        tunnelHoldInput(child->t, child->l, upstream);
    else if (flow->capacity_paused)
        tunnelHoldPressure(child->t, child->l, upstream);
    else
        tunnelReleaseInput(child->t, child->l, upstream);
}

static void park(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    mux_line_t *child  = lineGetState(line, t);
    if (! child->is_child)
    {
        const bool up = muxToCarrierUpstream(child);
        if (tunnelWrite(t, line, up) == kTunnelFlowProceed)
        {
            const bool waiting = tunnelRequestTurn(t, line, up, false);
            discard    waiting;
        }
        return;
    }
    mux_line_t *parent = child->parent;
    if (! parent || ! muxParentActive(t, parent->l))
        return;
    // The local hold FIFO wakes new arrivals at low water. A previously
    // selected capacity waiter keeps its place and its measured batch.
    if (parent->parent_state->output.sources_throttled)
    {
        if (child->writer)
            child->writer->selected = false;
        muxReactiveSyncSource(child);
        return;
    }
    queueWriter(child, plan, false);
    child->child_flow.capacity_paused = true;
    muxReactiveSyncSource(child);
}

static void cancel(tunnel_t *t, line_t *line)
{
    mux_line_t *child = lineGetState(line, t);
    if (! child->writer)
        return;
    assert(! child->writer->empty);
    muxReactiveForgetWriter(child);
    muxReactiveWakeWriter(child->parent);
    if (child->binding)
        muxReactiveSyncSource(child);
}

static void impossible(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    mux_line_t *child  = lineGetState(line, t);
    mux_line_t *parent = child->parent;
    muxReactiveForgetWriter(child);
    if (! parent)
        return;
    if (child->open_frame_submitted && plan->reason == kMuxEncodeLimit)
    {
        // The established batch cannot fit and no earlier output can
        // release space. Close admission before grant settlement can run.
        parent->parent_finishing = true;
        LOGW("Mux: complete encoded batch exceeds parent write limit (cid=%u charge=%zu limit=%u)",
             child->connection_id,
             plan->charge,
             parent->parent_state->limits->parent_write_limit);
        tunnelFailLine(t, parent->l);
        return;
    }
    muxReactiveWakeWriter(parent);
}

const tunnel_payload_admission_t muxReactiveAdmission = {
    .check      = check,
    .park       = park,
    .cancel     = cancel,
    .impossible = impossible,
};

static bool sendPair(mux_line_t *child)
{
    child->close_state = kMuxChildCloseLocalPending;
    if (! muxReactiveSendClose(child->t, child->parent->l, child->connection_id, false))
    {
        tunnelFailLine(child->t, child->l);
        return false;
    }
    return true;
}

void muxReactiveEmptyTurn(mux_line_t *child)
{
    mux_writer_wait_t *wait = child->writer;
    assert(wait && wait->empty);
    mux_line_t        *parent = child->parent;
    if (! muxParentActive(child->t, parent->l))
    {
        tunnelFailLine(child->t, child->l);
        return;
    }
    const tunnel_readiness_t ready = capacity(parent, &wait->plan);
    if (firstEligible(parent) != wait || ready == kPayloadBlocked)
    {
        wait->selected = false;
        return;
    }
    muxReactiveForgetWriter(child);
    if (ready == kPayloadImpossible)
    {
        muxReactiveWakeWriter(parent);
        tunnelFailLine(child->t, child->l);
        return;
    }
    if (sendPair(child))
        tunnelCompleteFinish(child->t, child->l);
}

void muxReactiveFinishChild(mux_line_t *child)
{
    mux_line_t *parent = child->parent;
    if (! parent || child->open_frame_submitted || child->close_state != kMuxChildCloseOpen)
        return;
    mux_encoding_t geometry;
    if (! muxParentActive(child->t, parent->l) ||
        muxMeasureEncoding(lineGetBufferPool(child->l), NULL, true, &geometry) != kMuxEncodeSuccess)
    {
        tunnelFailLine(child->t, child->l);
        return;
    }
    tunnel_payload_plan_t plan = {0};
    if (! measure(parent, &geometry, &plan))
    {
        tunnelFailLine(child->t, child->l);
        return;
    }
    if (! firstEligible(parent))
    {
        const tunnel_readiness_t ready = capacity(parent, &plan);
        if (ready == kPayloadImpossible)
        {
            tunnelFailLine(child->t, child->l);
            return;
        }
        if (ready == kPayloadReady)
        {
            discard sendPair(child);
            return;
        }
    }
    tunnelDeferFinish(child->t, child->l);
    queueWriter(child, &plan, true);
    muxReactiveWakeWriter(parent);
}
