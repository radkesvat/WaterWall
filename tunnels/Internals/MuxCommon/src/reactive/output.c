#include "MuxCommon/mux_line.h"

#include "MuxCommon/reactive/encode.h"
#include "loggers/network_logger.h"

static mux_line_t *muxChildFromFlow(mux_child_flow_t *flow)
{
    return flow ? (mux_line_t *) ((uint8_t *) flow - offsetof(mux_line_t, child_flow)) : NULL;
}

/* Capture every allocation before the first callback: A may destroy B. */
static line_t **muxSnapshotChildren(tunnel_t *t, line_t *parent_l, bool local, size_t *count)
{
    mux_line_t *parent = lineGetState(parent_l, t);
    *count             = local ? parent->parent_state->local_holds.count : parent->children_count;
    size_t bytes       = 0;
    if (! memoryTryComputeArraySize(*count, sizeof(line_t *), &bytes))
    {
        LOGE("Mux: child snapshot size is not representable");
        parent->role->loss(t, parent_l, true);
        return NULL;
    }
    line_t    **lines = *count ? memoryAllocate(bytes) : NULL;
    mux_line_t *child = local ? muxChildFromFlow(parent->parent_state->local_holds.head) : parent->child_next;
    for (size_t i = 0; i < *count; ++i)
    {
        assert(child != NULL);
        lines[i] = child->l;
        lineRef(lines[i]);
        child = local ? muxChildFromFlow(child->child_flow.hold_next) : child->child_next;
    }
    assert(child == NULL);
    return lines;
}

static void muxNotifyParentGate(tunnel_t *t, line_t *parent_l)
{
    mux_line_t *parent = muxOutputParent(t, parent_l);
    if (! parent || parent->parent_state->output.notifying)
        return;
    /* Publish the aggregate hold now. The output pump notifies siblings
     * from an independent root, rechecking after each callback. */
    if (! tunnelDispatchCanStartBatch(parent_l))
    {
        parent->parent_state->output.notify_pending = true;
        return;
    }
    parent->parent_state->output.notify_pending = false;
    parent->parent_state->output.notifying      = true;
    size_t   count;
    line_t **lines = muxSnapshotChildren(t, parent_l, false, &count);
    if (count && ! lines)
        return;
    for (size_t i = 0; i < count; ++i)
    {
        if (muxParentActive(t, parent_l) && parent->parent_state->output.sources_throttled &&
            lineCanStartWork(lines[i], t))
        {
            mux_line_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxChildCloseOpen)
                discard muxPauseChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.notifying = false;
}

static void muxWakeOutput(void *userdata)
{
    mux_parent_output_t *output = userdata;
    muxReactiveDrain(output->owner, output->carrier);
}

static void waitForFeedback(mux_parent_output_t *output, line_t *writer)
{
    assert(! tunnelFeedbackPending(&output->wake));
    const bool waiting = tunnelAfterLinkedFeedback(output->carrier, writer, &output->wake, muxWakeOutput, output);
    discard    waiting; // The parent inventory settles retained bytes at quiescence.
}

static void muxReleaseLocalHolds(tunnel_t *t, line_t *parent_l)
{
    mux_line_t *parent                     = lineGetState(parent_l, t);
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxSnapshotChildren(t, parent_l, true, &count);
    if (count && ! lines)
        return;
    bool releasing = true;
    for (size_t i = 0; i < count; ++i)
    {
        releasing = releasing && muxLocalReleaseReady(t, parent_l) && ! parent->parent_state->output.sources_throttled;
        if (releasing && lineCanStartWork(lines[i], t))
        {
            mux_line_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxChildCloseOpen &&
                child->child_flow.parent_write_paused && ! child->child_flow.source_starting)
            {
                if (muxResumeChildSource(t, parent_l, child, false, true) && lineRunnableEventCount(lines[i]) != 0 &&
                    lineIsAlive(lines[i]))
                {
                    waitForFeedback(&parent->parent_state->output, lines[i]);
                    releasing = false;
                }
            }
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxOutputParent(t, parent_l);
    if (parent)
    {
        parent->parent_state->output.notifying = false;
        if (muxParentActive(t, parent_l) && parent->parent_state->output.sources_throttled)
            muxNotifyParentGate(t, parent_l);
    }
}

/* Only a child Payload supplies a Data writer. Its frame protects it
 * throughout submission. An output wake borrows it only while linked. */
static void muxHoldWriter(tunnel_t *t, line_t *carrier, line_t *writer_l)
{
    if (! writer_l || ! muxParentActive(t, carrier) || ! lineCanStartWork(writer_l, t))
        return;
    mux_line_t          *parent = lineGetState(carrier, t);
    mux_line_t          *writer = lineGetState(writer_l, t);
    mux_parent_output_t *output = &parent->parent_state->output;
    if (writer->parent == parent && writer->close_state == kMuxChildCloseOpen &&
        (output->transport_paused || output->sources_throttled ||
         (! tunnelDispatchHasRunnableEntries(carrier) && tunnelPayloadPending(carrier, muxToCarrierUpstream(parent))) ||
         (! muxParentOutputBusy(output) && ! tunnelDispatchCanStartBatch(carrier) &&
          bufferqueueGetEntryCount(&output->pending))))
        discard muxPauseChildSource(t, carrier, writer, false, true);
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
    lineRef(carrier);
    const bool upstream = muxToCarrierUpstream(parent);
    output->owner       = t;
    output->carrier     = carrier;
    output->pumping     = true;
    unsigned entries    = 0;
    size_t   bytes      = 0;
    while (muxParentActive(t, carrier))
    {
        if (! tunnelDispatchCanStartBatch(carrier))
        {
            if (output->notify_pending || output->writer ||
                (! output->transport_paused &&
                 (output->sources_throttled || state->local_holds.count || bufferqueueGetEntryCount(&output->pending))))
                waitForFeedback(output, NULL);
            break;
        }
        if (output->notify_pending && ! output->notifying)
        {
            muxNotifyParentGate(t, carrier);
            continue;
        }
        if (output->writer)
        {
            line_t *writer = output->writer;
            output->writer = NULL;
            muxHoldWriter(t, carrier, writer);
            if (! muxParentActive(t, carrier))
                break;
        }
        if (output->transport_paused)
            break;

        /* A quiet worker may still own the last handoff. Wait for this
         * direction without blocking child input or carrier replies. */
        if (tunnelPayloadPending(carrier, upstream))
        {
            const bool waiting = tunnelAfterPayload(carrier, upstream, &output->wake, muxWakeOutput, output);
            discard    waiting; // Quiescence leaves cleanup to the carrier inventory.
            break;
        }
        if (! output->notifying &&
            bufferqueueGetCharge(&output->pending) <= state->limits->parent_write_resume_threshold)
        {
            if (output->sources_throttled)
                muxParentOutputSetThrottled(output, false, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(carrier))));
            if (state->local_holds.count)
                muxReleaseLocalHolds(t, carrier);
        }
        if (! muxParentActive(t, carrier) || tunnelFeedbackPending(&output->wake))
            break;
        if (! tunnelDispatchCanStartBatch(carrier) || tunnelPayloadPending(carrier, upstream))
            continue;
        if (output->transport_paused || ! bufferqueueGetEntryCount(&output->pending))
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
    }
    if (muxOutputParent(t, carrier))
    {
        output->pumping = false;
        if (! output->notifying && ! parent->children_count && parent->role->idle)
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
    line_t              *writer  = flag == kMuxFlagData ? child->l : NULL;
    if (state->pressure.output)
        muxPressureReactiveAdmit(&state->pressure,
                                 child ? child->pressure : NULL,
                                 child ? child->connection_id : 0,
                                 flag,
                                 direct != NULL,
                                 child ? &child->pending_child_data : NULL,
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
        output->writer  = writer;
        output->pumping = true;
        muxHandoff(t, carrier, muxToCarrierUpstream(parent), direct);
        if (muxOutputParent(t, carrier))
            output->pumping = false;
    }
    else if (! output->sources_throttled &&
             bufferqueueGetCharge(&output->pending) >= state->limits->parent_write_pause_threshold)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(carrier))));
        muxNotifyParentGate(t, carrier);
    }
    muxHoldWriter(t, carrier, writer);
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
    const bool           direct = ! muxParentOutputBusy(output) && ! output->transport_paused &&
                        ! tunnelDeliveryPending(carrier, muxToCarrierUpstream(parent)) &&
                        ! bufferqueueGetEntryCount(&output->pending);
    const size_t body =
        flag == kMuxFlagData ? sbufGetLength(buf) - (child->open_frame_submitted ? 1 : 2) * kMuxFrameLength : 0;
    if (! direct && ! muxParentOutputEnqueue(output, &buf, state->limits->parent_write_limit))
    {
        LOGE("Mux: parent write queue admission refused (retained-charge=%zu candidate-charge=%zu limit=%u)",
             bufferqueueGetCharge(&output->pending),
             sbufGetQueueCharge(buf),
             state->limits->parent_write_limit);
        lineReuseBuffer(carrier, buf);
        parent->role->loss(t, carrier, true);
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
    muxRequirePadding(t, open);
    if (LIKELY(bytes <= kMuxMaxDataFrameLength))
    {
        buf = muxEncodeDataFrame(pool, buf, child->connection_id, open);
        return muxSendParentOutput(t, parent->l, buf, child, kMuxFlagData);
    }

    mux_parent_state_t       *state = parent->parent_state;
    const mux_encode_result_t result =
        muxEncodeBatch(pool, buf, child->connection_id, open, &state->output, state->limits->parent_write_limit);
    if (result == kMuxEncodeSuccess)
        return publish(parent, child, kMuxFlagData, NULL, bytes);
    if (result == kMuxEncodeLengthOverflow)
    {
        LOGE("Mux: closing child cid %u with unrepresentable payload size %zu", child->connection_id, bytes);
        child->role->close(t, child->l);
    }
    else
    {
        LOGE("Mux: closing parent on complete batch refusal (retained-charge=%zu payload=%zu limit=%u)",
             bufferqueueGetCharge(&state->output.pending),
             bytes,
             state->limits->parent_write_limit);
        parent->role->loss(t, parent->l, true);
    }
    return false;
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

bool muxReactiveSendPause(tunnel_t *t, line_t *parent_l, mux_line_t *parent_ls, line_t *child_l, mux_line_t *child_ls)
{
    if (parent_ls->parent_finishing || child_ls->close_state != kMuxChildCloseOpen || child_ls->flow_paused_sent)
    {
        return true;
    }

    if (child_ls->pressure)
        muxPressureRequest(
            &parent_ls->parent_state->pressure, &child_ls->pressure->child, child_ls->pressure->decoded, true);
    return muxSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowPause);
}

bool muxReactiveSendClose(tunnel_t *t, line_t *parent_l, mux_cid_t cid, bool open_submitted)
{
    sbuf_t *buf = muxControlFrame(t, parent_l, cid, kMuxFlagClose, ! open_submitted);
    return muxSendParentOutput(t, parent_l, buf, NULL, kMuxFlagClose);
}
