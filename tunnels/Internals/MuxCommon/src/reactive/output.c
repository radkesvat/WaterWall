#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"

/* A later hop can retain a frame beyond Mux cleanup. WW releases the
 * budget and its node reservation together after the last such hop. */
typedef struct mux_output_binding_s
{
    buffer_budget_t          budget;
    tunnel_budget_observer_t observer;
    mux_memory_budget_t     *memory;
    mux_line_t              *parent;
    size_t                   reservation;
} mux_output_binding_t;

static void outputChanged(void *userdata)
{
    mux_output_binding_t *binding = userdata;
    mux_line_t           *parent  = binding->parent;
    if (! parent || parent->parent_finishing)
        return;
    mux_parent_state_t  *state  = parent->parent_state;
    mux_parent_output_t *output = &state->output;
    // A transform after Mux can also cross high water. Stop every
    // further writer before it stages another batch.
    if (! output->sources_throttled && muxOutputBacklog(output) >= state->limits->parent_write_pause_threshold)
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent->l))));
    if (state->pressure.output)
        muxPressureOutput(&state->pressure);
    if (! state->writer_head && ! state->local_holds.head && ! output->sources_throttled &&
        (parent->children_count || ! parent->role->idle || muxOutputCount(output)))
        return;
    const bool waiting = tunnelRequestTurn(parent->t, parent->l, output->upstream, false);
    discard    waiting; // Retirement and worker drain own remaining work.
}

static void releaseOutput(void *userdata)
{
    mux_output_binding_t *binding = userdata;
    assert(! binding->parent);
    bufferbudgetAssertEmpty(&binding->budget);
    muxMemoryRelease(binding->memory, binding->reservation);
    memoryFree(binding);
}

bool muxReactiveBindOutput(mux_line_t *parent, mux_memory_budget_t *memory)
{
    mux_parent_state_t   *state   = parent->parent_state;
    mux_parent_output_t  *output  = &state->output;
    const size_t          limit   = state->limits->parent_write_limit;
    mux_output_binding_t *binding = memoryAllocateZero(sizeof(*binding));
    bufferbudgetInit(&binding->budget, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = limit});
    if (! lineTryRebindBudget(parent->t, parent->l, output->upstream, &binding->budget, limit))
    {
        memoryFree(binding);
        return false;
    }
    output->binding = binding;
    binding->memory = memory;
    binding->parent = parent;
    if (memory->limit)
    {
        assert(state->memory_charge >= limit);
        binding->reservation = limit;
        state->memory_charge -= limit;
    }
    binding->observer =
        (tunnel_budget_observer_t) {.context = binding, .changed = outputChanged, .release = releaseOutput};
    lineObserveBudget(parent->t, parent->l, output->upstream, &binding->observer);
    return true;
}

void muxReactiveUnlinkOutput(mux_parent_output_t *output)
{
    if (output->binding)
        output->binding->parent = NULL;
}

/* Unlink before releasing. The producer may refill the carrier or
 * retire any sibling, so always take a fresh head on the next turn. */
static void releaseWriter(mux_line_t *parent)
{
    mux_parent_state_t *state = parent->parent_state;
    mux_child_flow_t   *flow  = state->local_holds.head;
    mux_line_t         *child = (mux_line_t *) ((uint8_t *) flow - offsetof(mux_line_t, child_flow));
    muxHoldRemove(&state->local_holds, flow);
    muxReactiveSyncSource(child);
}

static bool atLowWater(const mux_parent_state_t *state)
{
    return muxOutputBacklog(&state->output) <= state->limits->parent_write_resume_threshold;
}

/* Gate the carrier's own input, leaving encoded frames in WW's queue.
 * A later hold may race a single handoff. Recheck after every frame,
 * including the last one, before another frame can leave this slot. */
static void checkCarrier(mux_line_t *parent)
{
    mux_parent_state_t     *state    = parent->parent_state;
    tunnel_t               *t        = parent->t;
    line_t                 *carrier  = parent->l;
    const bool              up       = state->output.upstream;
    const tunnel_progress_t progress = tunnelWrite(t, carrier, up);
    if (progress == kTunnelFlowWaiting)
        tunnelHoldInput(t, carrier, up);
    else if (progress == kTunnelFlowProceed && state->local_holds.head && atLowWater(state))
    {
        // The oldest held child gets this crossing before the next frame.
        tunnelHoldInput(t, carrier, up);
        const bool waiting = tunnelRequestTurn(t, carrier, up, false);
        discard    waiting;
    }
}

/* WW drains the encoded queue itself. Mux only has to choose the next
 * child when capacity returns, and release local holds at low water. */
void muxReactiveDrain(tunnel_t *t, line_t *carrier)
{
    if (! muxParentActive(t, carrier))
        return;
    mux_line_t          *parent = lineGetState(carrier, t);
    mux_parent_state_t  *state  = parent->parent_state;
    mux_parent_output_t *output = &state->output;
    const bool           up     = output->upstream;
    const tunnel_progress_t progress = tunnelWrite(t, carrier, up);
    if (progress == kTunnelFlowStopped)
        return;
    if (progress == kTunnelFlowWaiting)
        tunnelHoldInput(t, carrier, up);
    else
    {
        if (atLowWater(state))
        {
            if (output->sources_throttled)
                muxParentOutputSetThrottled(output, false, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(carrier))));
            if (state->local_holds.head)
            {
                tunnelHoldInput(t, carrier, up);
                releaseWriter(parent);
                // Give this child a turn before the next release or
                // carrier delivery. It may immediately refill the queue.
                const bool waiting = tunnelRequestTurn(t, carrier, up, false);
                discard    waiting;
                return;
            }
        }
        tunnelReleaseInput(t, carrier, up);
    }
    // A control can have crossed high water without holding its own
    // child. Recheck capacity-only waiters after the gate has reopened.
    muxReactiveWakeWriter(parent);
    if (! parent->children_count && parent->role->idle)
        parent->role->idle(t, carrier);
}

void muxReactiveDeliver(mux_line_t *parent, sbuf_t *buf)
{
    mux_parent_state_t *state = parent->parent_state;
    if (state->pressure.output)
        muxPressureReactivePop(&state->pressure, buf);
    if (muxToCarrierUpstream(parent))
        tunnelNextUpstreamPayload(parent->t, parent->l, buf);
    else
        tunnelPrevDownstreamPayload(parent->t, parent->l, buf);
    checkCarrier(parent);
}

/* Child delivery is on another line. WW queues every piece of its
 * measured batch before the parent or any neighbor can run. Controls
 * enter this same slot, including replies to incoming carrier frames. */
static void stage(void *context, sbuf_t *frame)
{
    mux_parent_output_t *output = context;
    if (output->upstream)
        tunnelUpstreamPayload(output->owner, output->carrier, frame);
    else
        tunnelDownstreamPayload(output->owner, output->carrier, frame);
}

static void publish(mux_line_t *parent, mux_line_t *child, uint8_t flag, size_t body)
{
    mux_parent_state_t *state = parent->parent_state;
    if (state->pressure.output)
        muxPressureReactiveAdmit(&state->pressure,
                                 child ? child->pressure : NULL,
                                 child ? child->connection_id : 0,
                                 flag,
                                 child ? muxPressureDirection(child->l, ! muxToCarrierUpstream(parent))
                                       : (mux_pressure_queue_t) {0},
                                 body);
    if (child)
    {
        if (flag == kMuxFlagData)
            child->open_frame_submitted = true;
        if (flag == kMuxFlagFlowPause || flag == kMuxFlagFlowResume)
            child->flow_paused_sent = flag == kMuxFlagFlowPause;
    }
}

bool muxSendParentOutput(tunnel_t *t, line_t *carrier, sbuf_t *buf, mux_line_t *child, uint8_t flag)
{
    if (! muxParentActive(t, carrier))
    {
        lineReuseBuffer(carrier, buf);
        return false;
    }
    mux_line_t          *parent = lineGetState(carrier, t);
    mux_parent_state_t  *state  = parent->parent_state;
    mux_parent_output_t *output = &state->output;
    assert(flag != kMuxFlagData);
    if (! muxOutputFits(muxOutputCharge(output),
                        sbufGetQueueCharge(buf),
                        1,
                        tunnelQueuedEventSize(),
                        state->limits->parent_write_limit))
    {
        LOGE("Mux: carrier cannot admit a required frame (charge=%zu limit=%u)",
             muxOutputCharge(output),
             state->limits->parent_write_limit);
        lineReuseBuffer(carrier, buf);
        parent->parent_finishing = true;
        tunnelFailLine(t, carrier);
        return false;
    }
    // A timer probe may enter inline. Publish its state first.
    publish(parent, child, flag, 0);
    lineRef(carrier);
    checkCarrier(parent);
    stage(output, buf);
    const bool accepted = muxParentActive(t, carrier);
    lineUnref(carrier);
    return accepted;
}

void muxReactiveSend(mux_line_t *child, sbuf_t *buf, const mux_encoding_t *geometry)
{
    mux_line_t    *parent = child->parent;
    tunnel_t      *t      = child->t;
    buffer_pool_t *pool   = lineGetBufferPool(child->l);
    const size_t   bytes  = sbufGetLength(buf);
    const bool     open   = ! child->open_frame_submitted;
    muxRequirePadding(t, open);
    checkCarrier(parent);
    mux_parent_output_t *output = &parent->parent_state->output;
    if (LIKELY(bytes <= kMuxMaxDataFrameLength))
        stage(output, muxEncodeSingle(pool, buf, child->connection_id, open));
    else
        muxEncodeBatch(pool, buf, child->connection_id, open, geometry, stage, output);
    if (! muxParentActive(t, parent->l))
        return;
    publish(parent, child, kMuxFlagData, bytes);
    if (open)
        muxReactiveObserve(child);
    if (output->sources_throttled)
        muxReactiveSyncSource(child);
    else
        muxReactiveWakeWriter(parent);
}

bool muxSendControlFrame(tunnel_t *t, line_t *parent_l, mux_line_t *parent_ls, line_t *child_l, mux_cid_t cid,
                         uint8_t flag)
{
    if (parent_ls->parent_finishing)
        return false;
    mux_line_t *child       = lineGetState(child_l, t);
    sbuf_t     *control_buf = muxControlFrame(t, parent_l, cid, flag, false);
    lineRef(child_l);
    const bool parent_alive = muxSendParentOutput(t, parent_l, control_buf, child, flag);
    const bool child_alive =
        lineCanStartWork(child_l, t) && child->parent == parent_ls && child->close_state == kMuxChildCloseOpen;
    lineUnref(child_l);
    return parent_alive && child_alive;
}

bool muxReactiveSendClose(tunnel_t *t, line_t *parent_l, mux_cid_t cid, bool open_submitted)
{
    sbuf_t *buf = muxControlFrame(t, parent_l, cid, kMuxFlagClose, ! open_submitted);
    return muxSendParentOutput(t, parent_l, buf, NULL, kMuxFlagClose);
}
