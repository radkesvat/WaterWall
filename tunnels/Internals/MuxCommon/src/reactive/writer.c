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
    tunnel_feedback_wait_t turn;
    bool                   empty;
    bool                   selected;
};

bool muxReactiveCanSendDirect(const mux_line_t *parent)
{
    const mux_parent_output_t *output = &parent->parent_state->output;
    const bool                 upstream = muxToCarrierUpstream(parent);
    return ! muxParentOutputBusy(output) && ! output->transport_paused &&
           ! bufferqueueGetEntryCount(&output->pending) && ! muxOutputPending(parent->t, parent->l, upstream) &&
           ! tunnelNeighborPayloadBlocked(parent->t, parent->l, upstream);
}

static bool fits(const mux_line_t *parent, const tunnel_payload_plan_t *plan)
{
    if (plan->slots == 1 && muxReactiveCanSendDirect(parent))
        return true;
    const mux_parent_state_t *state = parent->parent_state;
    const buffer_queue_t     *queue = &state->output.pending;
    const size_t              used  = bufferqueueGetCharge(queue);
    const size_t              limit = state->limits->parent_write_limit;
    return used <= limit && plan->charge <= limit - used && bufferqueueCanReserveExtra(queue, plan->slots);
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
    plan->charge = geometry.charge;
    plan->slots  = geometry.slots;
    if (plan->slots > 1 && (plan->charge > state->limits->parent_write_limit ||
                            ! bufferqueueCanReserveExtra(&(buffer_queue_t) {0}, plan->slots)))
    {
        plan->reason = kMuxEncodeLimit;
        return kPayloadImpossible;
    }
    const mux_writer_wait_t *first = firstEligible(parent);
    if (first && first->child != child)
        return kPayloadBlocked;
    return fits(parent, plan) ? kPayloadReady : kPayloadBlocked;
}

static tunnel_readiness_t prepare(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard           buf;
    const mux_line_t *child  = lineGetState(line, t);
    const mux_line_t *parent = child->parent;
    if (plan->slots == 1 && muxReactiveCanSendDirect(parent))
        return kPayloadReady;
    // Reserve reusable deque storage only. No entry, charge or encoder
    // state is published if the final deadline or grant check refuses.
    buffer_queue_t *queue = &parent->parent_state->output.pending;
    if (bufferqueueReserveExtra(queue, plan->slots))
        return kPayloadReady;
    if (bufferqueueGetEntryCount(queue) || plan->slots == 1)
        return kPayloadBlocked;
    plan->reason = kMuxEncodeLimit;
    return kPayloadImpossible;
}

static void emptyTurn(void *userdata);

void muxReactiveWakeWriter(mux_line_t *parent)
{
    if (! muxParentActive(parent->t, parent->l))
        return;
    mux_writer_wait_t *wait = firstEligible(parent);
    if (! wait || wait->selected || ! fits(parent, &wait->plan))
        return;
    wait->selected    = true;
    mux_line_t *child = wait->child;
    if (wait->empty)
    {
        if (! tunnelDecide(child->t, child->l, true, kTunnelDecisionReady, true, &wait->turn, emptyTurn, wait))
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
    tunnelCancelFeedback(&wait->turn);
    child->child_flow.capacity_paused = false;
    child->writer                     = NULL;
    memoryFree(wait);
}

static void releaseSource(void *userdata)
{
    mux_line_t *child = userdata;
    muxCancelWait(&child->release);
    if (child->parent)
        muxReactiveSyncSource(child);
}

static void afterInput(mux_line_t *child)
{
    if (child->release || ! lineCanStartWork(child->l, child->t))
        return;
    child->release = memoryAllocateZero(sizeof(*child->release));
    if (! tunnelDecide(child->t,
                       child->l,
                       muxToCarrierUpstream(child->parent),
                       kTunnelDecisionInputDrained,
                       false,
                       child->release,
                       releaseSource,
                       child))
        muxCancelWait(&child->release);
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
    // Recheck the shared gate even on a delayed input-drained or peer
    // Resume. A different writer may have filled the FIFO meanwhile.
    if (parent->parent_state->output.sources_throttled)
        muxHoldAdd(&parent->parent_state->local_holds, flow);
    const bool block = flow->peer_flow_paused || flow->parent_write_paused;
    // A capacity wait is already a WW gate. Keep it independent of the
    // writer and wire holds so an exact-fit retry cannot clear either.
    if (tunnelInputBlocked(child->t, child->l, upstream) != block)
    {
        if (upstream)
        {
            if (block)
                tunnelBlockUpstreamPayload(child->t, child->l);
            else
                tunnelUnblockUpstreamPayload(child->t, child->l);
        }
        else if (block)
            tunnelBlockDownstreamPayload(child->t, child->l);
        else
            tunnelUnblockDownstreamPayload(child->t, child->l);
    }
    muxReactiveWakeWriter(parent);
    if (! tunnelCanSend(child->t, child->l, ! upstream))
        return;
    if (! muxChildSourcePaused(flow, true) && flow->source_pause_notified &&
        tunnelReceiverPayloadPending(child->t, child->l, upstream))
    {
        afterInput(child);
        return;
    }
    muxChildFlowSync(child->t, child->l, flow, true, false, child->role->orientation);
}

static void park(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    mux_line_t *child  = lineGetState(line, t);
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
    // A direct-only turn can depend on the last carrier handoff.
    muxReactiveDrain(t, parent->l);
}

static void cancel(tunnel_t *t, line_t *line)
{
    mux_line_t *child = lineGetState(line, t);
    if (! child->writer)
        return;
    assert(! child->writer->empty);
    muxReactiveForgetWriter(child);
    muxReactiveWakeWriter(child->parent);
    if (child->binding && child->child_flow.source_pause_notified)
        afterInput(child);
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
        // An established split batch cannot be represented in the empty
        // FIFO. Close carrier admission before grant settlement can run.
        parent->parent_finishing = true;
        LOGW("Mux: complete split batch exceeds parent write limit (cid=%u charge=%zu limit=%u)",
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
    .prepare    = prepare,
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

static void emptyTurn(void *userdata)
{
    mux_writer_wait_t *wait   = userdata;
    mux_line_t        *child  = wait->child;
    mux_line_t        *parent = child->parent;
    if (! muxParentActive(child->t, parent->l))
    {
        tunnelFailLine(child->t, child->l);
        return;
    }
    if (firstEligible(parent) != wait || ! fits(parent, &wait->plan))
    {
        wait->selected = false;
        return;
    }
    muxReactiveForgetWriter(child);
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
    const tunnel_payload_plan_t plan = {.charge = geometry.charge, .slots = 1};
    if (! firstEligible(parent) && fits(parent, &plan))
    {
        discard sendPair(child);
        return;
    }
    tunnelDeferFinish(child->t, child->l);
    queueWriter(child, &plan, true);
    muxReactiveWakeWriter(parent);
    muxReactiveDrain(child->t, parent->l);
}
