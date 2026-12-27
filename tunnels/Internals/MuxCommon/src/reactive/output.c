#include "MuxCommon/mux_line.h"

#include "MuxCommon/reactive/encode.h"
#include "loggers/network_logger.h"

static void muxWakeOutput(void *userdata);

static void continueOutput(mux_parent_output_t *output)
{
    assert(! tunnelFeedbackPending(&output->wake));
    const bool waiting = tunnelContinue(output->carrier, &output->wake, muxWakeOutput, output);
    discard    waiting; // The parent inventory settles retained bytes at quiescence.
}

/* Unlink before calling out. A Resume can refill the FIFO or retire
 * any sibling, so the pump always takes a fresh head on its next turn. */
static bool releaseWriter(mux_line_t *parent)
{
    mux_parent_state_t *state = parent->parent_state;
    mux_child_flow_t   *flow  = state->local_holds.head;
    mux_line_t         *child = (mux_line_t *) ((uint8_t *) flow - offsetof(mux_line_t, child_flow));
    line_t             *line  = child->l;
    lineRef(line);
    muxHoldRemove(&state->local_holds, flow);
    // A write parked solely at high water has no separate capacity turn.
    if (! child->writer)
        tunnelWakePayload(child->t, line, muxToCarrierUpstream(parent));
    muxReactiveSyncSource(child);
    const bool runnable = lineIsAlive(line) && lineRunnableEventCount(line) != 0;
    lineUnref(line);
    return runnable;
}

void muxPauseTransport(mux_line_t *parent)
{
    mux_parent_state_t *state      = parent->parent_state;
    state->output.transport_paused = true;
    // Credit also holds a writer whose carrier handoff has parked.
    if (state->credit && tunnelPayloadPending(parent->l, muxToCarrierUpstream(parent)))
        muxCreditPump(state->credit);
}

void muxReactiveDrain(tunnel_t *t, line_t *carrier)
{
    if (! muxParentActive(t, carrier))
        return;
    mux_line_t          *parent = lineGetState(carrier, t);
    mux_parent_state_t  *state  = parent->parent_state;
    mux_parent_output_t *output = &state->output;
    if (muxParentOutputBusy(output))
        return;
    output->owner   = t;
    output->carrier = carrier;
    if (tunnelDispatchCanStartBatch(carrier))
        muxWakeOutput(output);
    else if (state->writer_head || muxOutputPending(t, carrier, muxToCarrierUpstream(parent)) ||
             (! output->transport_paused &&
              (output->sources_throttled || state->local_holds.count || bufferqueueGetEntryCount(&output->pending))))
        continueOutput(output);
}

static void muxWakeOutput(void *userdata)
{
    mux_parent_output_t *output  = userdata;
    tunnel_t            *t       = output->owner;
    line_t              *carrier = output->carrier;
    if (! muxParentActive(t, carrier))
        return;
    mux_line_t         *parent = lineGetState(carrier, t);
    mux_parent_state_t *state  = parent->parent_state;
    lineRef(carrier);
    const bool upstream = muxToCarrierUpstream(parent);
    output->pumping     = true;
    unsigned entries    = 0;
    size_t   bytes      = 0;
    while (muxParentActive(t, carrier))
    {
        const bool delivery     = tunnelPayloadPending(carrier, upstream);
        const bool needs_writer = state->writer_head || state->local_holds.head || output->sources_throttled ||
                                  bufferqueueGetEntryCount(&output->pending);
        if (delivery || tunnelPressurePending(t, carrier, upstream) ||
            (needs_writer && tunnelNeighborPayloadBlocked(t, carrier, upstream)))
        {
            // A receiver can close its gate without returning Pause,
            // even as it consumes the last frame before low water.
            const tunnel_decision_kind_t kind = delivery       ? kTunnelDecisionDelivery
                                                : needs_writer ? kTunnelDecisionWritable
                                                               : kTunnelDecisionPressure;
            const bool waiting = tunnelDecide(t, carrier, upstream, kind, false, &output->wake, muxWakeOutput, output);
            discard    waiting; // Retirement and worker drain own any remaining FIFO.
            break;
        }
        if (output->transport_paused)
            break;
        if (bufferqueueGetCharge(&output->pending) <= state->limits->parent_write_resume_threshold)
        {
            if (output->sources_throttled)
                muxParentOutputSetThrottled(output, false, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(carrier))));
            if (state->local_holds.head)
            {
                if (releaseWriter(parent) && muxParentActive(t, carrier) &&
                    (state->local_holds.head || bufferqueueGetEntryCount(&output->pending)))
                {
                    // Let the released writer run before another release
                    // or FIFO pop. An idle pump would obstruct a direct send.
                    continueOutput(output);
                    break;
                }
                continue;
            }
        }
        if (! bufferqueueGetEntryCount(&output->pending))
            break;
        if (muxTurnFull(bytes, entries))
        {
            discard wloopDefer(getCurrentWorkerLoop(), &output->turn, muxWakeOutput, output);
            break;
        }
        sbuf_t *buf = bufferqueuePopFront(&output->pending);
        ++entries;
        bytes += sbufGetLength(buf);
        if (state->pressure.output)
            muxPressureReactivePop(&state->pressure, buf);
        muxHandoff(t, carrier, upstream, buf);
        if (muxParentActive(t, carrier))
            muxReactiveWakeWriter(parent);
    }
    if (muxOutputParent(t, carrier))
    {
        output->pumping = false;
        muxReactiveWakeWriter(parent);
        if (muxParentActive(t, carrier) && ! parent->children_count && parent->role->idle)
            parent->role->idle(t, carrier);
    }
    lineUnref(carrier);
}

/* Publish wire state before the first pressure callback. A split batch
 * has already entered the FIFO as a unit. */
static bool publish(mux_line_t *parent, mux_line_t *child, uint8_t flag, sbuf_t *direct, size_t body)
{
    line_t              *carrier = parent->l;
    tunnel_t            *t       = parent->t;
    mux_parent_state_t  *state   = parent->parent_state;
    mux_parent_output_t *output  = &state->output;
    if (state->pressure.output)
        muxPressureReactiveAdmit(&state->pressure,
                                 child ? child->pressure : NULL,
                                 child ? child->connection_id : 0,
                                 flag,
                                 direct != NULL,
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
    lineRef(carrier);
    if (direct)
    {
        output->pumping = true;
        muxHandoff(t, carrier, muxToCarrierUpstream(parent), direct);
        if (muxOutputParent(t, carrier))
            output->pumping = false;
    }
    else if (! output->sources_throttled &&
             bufferqueueGetCharge(&output->pending) >= state->limits->parent_write_pause_threshold)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(carrier))));
        // Admission closes for every child now. Only the producer
        // crossing the threshold needs a notification on this turn.
        if (flag == kMuxFlagData)
            muxReactiveSyncSource(child);
    }
    muxReactiveDrain(t, carrier);
    const bool alive = muxOutputParent(t, carrier) != NULL;
    lineUnref(carrier);
    return alive;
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
    const bool           direct = muxReactiveCanSendDirect(parent);
    const size_t body =
        flag == kMuxFlagData ? sbufGetLength(buf) - (child->open_frame_submitted ? 1 : 2) * kMuxFrameLength : 0;
    if (! direct && ! muxParentOutputEnqueue(output, &buf, state->limits->parent_write_limit))
    {
        LOGE("Mux: parent write queue admission refused (retained-charge=%zu candidate-charge=%zu limit=%u)",
             bufferqueueGetCharge(&output->pending),
             sbufGetQueueCharge(buf),
             state->limits->parent_write_limit);
        lineReuseBuffer(carrier, buf);
        parent->parent_finishing = true;
        tunnelFailLine(t, carrier);
        return false;
    }
    return publish(parent, child, flag, direct ? buf : NULL, body);
}

bool muxReactiveSend(mux_line_t *child, sbuf_t *buf)
{
    mux_line_t    *parent = child->parent;
    tunnel_t      *t      = child->t;
    buffer_pool_t *pool   = lineGetBufferPool(child->l);
    const size_t   bytes  = sbufGetLength(buf);
    const bool     open   = ! child->open_frame_submitted;
    const bool     waited = child->writer != NULL;
    muxRequirePadding(t, open);
    muxReactiveForgetWriter(child);
    bool accepted;
    if (LIKELY(bytes <= kMuxMaxDataFrameLength))
    {
        buf      = muxEncodeSingle(pool, buf, child->connection_id, open);
        accepted = muxSendParentOutput(t, parent->l, buf, child, kMuxFlagData);
    }
    else
    {
        mux_parent_state_t       *state = parent->parent_state;
        const mux_encode_result_t result =
            muxEncodeBatch(pool, buf, child->connection_id, open, &state->output, state->limits->parent_write_limit);
        // WW prepared exactly this geometry before committing the grant.
        assert(result == kMuxEncodeSuccess);
        if (UNLIKELY(result != kMuxEncodeSuccess))
        {
            if (! open && result == kMuxEncodeLimit)
                tunnelFailLine(t, parent->l);
            tunnelFailLine(t, child->l);
            return false;
        }
        accepted = publish(parent, child, kMuxFlagData, NULL, bytes);
    }
    if (accepted)
    {
        if (open)
            muxReactiveObserve(child);
        if (waited)
            muxReactiveSyncSource(child);
        else
            muxReactiveWakeWriter(parent);
    }
    return accepted;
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
