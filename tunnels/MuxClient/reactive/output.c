#include "MuxClient/parent.h"

#include "MuxCommon/reactive/encode.h"
#include "MuxCommon/reactive/retention.h"
#include "loggers/network_logger.h"

static muxclient_lstate_t *muxclientChildFromFlow(mux_child_flow_t *flow)
{
    return flow ? (muxclient_lstate_t *) ((uint8_t *) flow - offsetof(muxclient_lstate_t, child_flow)) : NULL;
}

/* Capture every allocation before the first callback: A may destroy B. */
static line_t **muxclientSnapshotChildren(tunnel_t *t, line_t *parent_l, bool local, size_t *count)
{
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    *count                     = local ? parent->parent_state->local_holds.count : parent->children_count;
    size_t bytes               = 0;
    if (! memoryTryComputeArraySize(*count, sizeof(line_t *), &bytes))
    {
        LOGE("MuxClient: child snapshot size is not representable");
        muxclientHandleParentLoss(t, parent_l, true);
        return NULL;
    }
    line_t            **lines = *count ? memoryAllocate(bytes) : NULL;
    muxclient_lstate_t *child =
        local ? muxclientChildFromFlow(parent->parent_state->local_holds.head) : parent->child_next;
    for (size_t i = 0; i < *count; ++i)
    {
        assert(child != NULL);
        lines[i] = child->l;
        lineRef(lines[i]);
        child = local ? muxclientChildFromFlow(child->child_flow.hold_next) : child->child_next;
    }
    assert(child == NULL);
    return lines;
}

static void muxclientNotifyParentGate(tunnel_t *t, line_t *parent_l)
{
    muxclient_lstate_t *parent = muxclientOutputParent(t, parent_l);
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
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxclientSnapshotChildren(t, parent_l, false, &count);
    if (count && ! lines)
        return;
    for (size_t i = 0; i < count; ++i)
    {
        if (muxclientParentActive(t, parent_l) && parent->parent_state->output.sources_throttled &&
            lineCanStartWork(lines[i], t))
        {
            muxclient_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxClientChildCloseOpen)
                discard muxclientPauseChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxclientOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.notifying = false;
}

static void muxclientWakeOutput(void *userdata);

static void muxclientReleaseLocalHolds(tunnel_t *t, line_t *parent_l)
{
    muxclient_lstate_t *parent             = lineGetState(parent_l, t);
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxclientSnapshotChildren(t, parent_l, true, &count);
    if (count && ! lines)
        return;
    bool releasing = true;
    for (size_t i = 0; i < count; ++i)
    {
        releasing =
            releasing && muxclientLocalReleaseReady(t, parent_l) && ! parent->parent_state->output.sources_throttled;
        if (releasing && lineCanStartWork(lines[i], t))
        {
            muxclient_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxClientChildCloseOpen &&
                child->child_flow.parent_write_paused && ! child->child_flow.source_starting)
            {
                if (muxclientResumeChildSource(t, parent_l, child, false, true) &&
                    linePendingDispatchCount(lines[i]) != 0 && lineIsAlive(lines[i]))
                {
                    muxParentOutputDefer(&parent->parent_state->output, t, parent_l, lines[i], muxclientWakeOutput);
                    releasing = false;
                }
            }
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxclientOutputParent(t, parent_l);
    if (parent)
    {
        parent->parent_state->output.notifying = false;
        if (muxclientParentActive(t, parent_l) && parent->parent_state->output.sources_throttled)
            muxclientNotifyParentGate(t, parent_l);
    }
}

static void muxclientHoldWriter(tunnel_t *t, line_t *parent_l, line_t *writer_l);

static void muxclientWakeOutput(void *userdata)
{
    mux_parent_output_t *output = userdata;
    muxclientDrainParentOutput(output->owner, output->carrier);
}

void muxclientReactiveDrain(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent)
{
    muxclient_tstate_t *ts = tunnelGetState(t);
    lineRef(parent_l);
    parent->parent_state->output.pumping = true;
    while (muxclientParentActive(t, parent_l))
    {
        mux_parent_output_t *waiting = &parent->parent_state->output;
        if (! tunnelDispatchCanStartBatch(parent_l))
        {
            if (waiting->notify_pending || waiting->writer ||
                (! waiting->transport_paused &&
                 (waiting->sources_throttled || parent->parent_state->local_holds.count ||
                  bufferqueueGetEntryCount(&waiting->pending))))
                muxParentOutputDefer(waiting, t, parent_l, NULL, muxclientWakeOutput);
            break;
        }
        if (waiting->notify_pending && ! waiting->notifying)
        {
            muxclientNotifyParentGate(t, parent_l);
            continue;
        }
        if (waiting->writer != NULL)
        {
            line_t *writer  = waiting->writer;
            waiting->writer = NULL;
            muxclientHoldWriter(t, parent_l, writer);
            if (! muxclientParentActive(t, parent_l))
                break;
        }
        parent                      = lineGetState(parent_l, t);
        mux_parent_output_t *output = &parent->parent_state->output;
        if (output->transport_paused)
            break;
        if (! output->notifying && output->charge <= ts->parent_write_resume_threshold)
        {
            if (output->sources_throttled)
                muxParentOutputSetThrottled(output, false, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
            if (parent->parent_state->local_holds.count)
                muxclientReleaseLocalHolds(t, parent_l);
        }
        if (! muxclientParentActive(t, parent_l))
            break;
        parent = lineGetState(parent_l, t);
        output = &parent->parent_state->output;
        if (output->wake.companion != NULL)
            break;
        if (! tunnelDispatchCanStartBatch(parent_l))
            continue;
        if (output->transport_paused || ! bufferqueueGetEntryCount(&output->pending))
            break;
        /* A new snapshot requires FIFO progress; starting children finish in Init/Est. */
        sbuf_t *buf = muxParentOutputPop(output);
        if (parent->parent_state->pressure.output)
            muxPressureReactivePop(&parent->parent_state->pressure, buf);
        tunnelNextUpStreamPayload(t, parent_l, buf);
    }
    parent = muxclientOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.pumping = false;
    if (parent && ! parent->parent_state->output.notifying && parent->children_count == 0 &&
        muxclientParentShouldCloseWhenIdle(ts, parent))
        muxclientCloseIdleExhaustedParentLine(t, ts, lineGetWID(parent_l), parent_l, parent);
    lineUnref(parent_l);
}

/* Only a child Payload supplies a Data writer. Its frame protects it
 * throughout submission. An output wake borrows it only while linked. */
static void muxclientHoldWriter(tunnel_t *t, line_t *parent_l, line_t *writer_l)
{
    if (! writer_l || ! muxclientParentActive(t, parent_l) || ! lineCanStartWork(writer_l, t))
        return;
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    muxclient_lstate_t *writer = lineGetState(writer_l, t);
    if (writer->parent == parent && writer->close_state == kMuxClientChildCloseOpen &&
        (parent->parent_state->output.transport_paused || parent->parent_state->output.sources_throttled ||
         (! muxParentOutputBusy(&parent->parent_state->output) && ! tunnelDispatchCanStartBatch(parent_l) &&
          bufferqueueGetEntryCount(&parent->parent_state->output.pending))))
        discard muxclientPauseChildSource(t, parent_l, writer, false, true);
}

bool muxclientSendParentOutput(tunnel_t *t, line_t *parent_l, sbuf_t *buf, muxclient_lstate_t *child, uint8_t flag)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    buffer_pool_t      *pool   = lineGetBufferPool(parent_l);
    if (muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) || parent->parent_finishing)
    {
        bufferpoolReuseBuffer(pool, buf);
        return false;
    }
    lineRef(parent_l);
    line_t *writer_l = child && flag == kMuxFlagData ? child->l : NULL;
    mux_parent_output_t *output = &parent->parent_state->output;
    assert((flag != kMuxFlagPing && flag != kMuxFlagPong) ||
           (sbufGetLength(buf) == kMuxFrameLength && (sbufGetRawPtr(buf))[3] == flag));
    const bool direct = ! muxParentOutputBusy(output) && ! output->transport_paused &&
                        ! tunnelDispatchHasFeedback(parent_l) && bufferqueueGetEntryCount(&output->pending) == 0;
    if (! direct)
    {
        buf                 = muxPrepareRetainedCandidate(pool, buf, false);
        const bool admitted = muxParentOutputEnqueue(output, &buf, ts->parent_write_limit);
        if (! admitted)
        {
            const size_t candidate_charge = sbufGetQueueCharge(buf);
            const char  *reason =
                output->charge > ts->parent_write_limit || candidate_charge > ts->parent_write_limit - output->charge
                     ? "resource limit exceeded"
                     : "reservation refused";
            LOGE("MuxClient: parent write queue %s "
                 "(retained-charge=%zu candidate-charge=%zu limit=%u)",
                 reason,
                 output->charge,
                 candidate_charge,
                 ts->parent_write_limit);
            bufferpoolReuseBuffer(pool, buf);
            muxclientHandleParentLoss(t, parent_l, true);
            lineUnref(parent_l);
            return false;
        }
    }
    /* Admission and wire-state publication precede forwarding and gate fanout. */
    if (parent->parent_state->pressure.output)
        muxPressureReactiveAdmit(&parent->parent_state->pressure,
                                 child ? child->pressure : NULL,
                                 child ? child->connection_id : 0,
                                 flag,
                                 direct,
                                 child ? &child->pending_child_data : NULL,
                                 sbufGetLength(buf),
                                 child && ! child->open_frame_submitted);
    if (child != NULL)
    {
        if (flag == kMuxFlagData)
            child->open_frame_submitted = true;
        if (flag == kMuxFlagFlowPause)
            child->flow_paused_sent = true;
        if (flag == kMuxFlagFlowResume)
            child->flow_paused_sent = false;
    }
    if (direct)
    {
        /* An asynchronous Pause belongs to the writer which was admitted
         * before it. Unlink clears the borrowed association. */
        output->writer = writer_l;
        muxclientWriteDirect(t, parent_l, output, buf);
    }
    else if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxclientNotifyParentGate(t, parent_l);
    }
    muxclientHoldWriter(t, parent_l, writer_l);
    muxclientDrainParentOutput(t, parent_l);
    const bool alive = muxclientOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return alive;
}

bool muxclientSendSpliceBatch(tunnel_t *t, line_t *parent_l, sbuf_t *input, muxclient_lstate_t *child)
{
    muxclient_tstate_t  *ts     = tunnelGetState(t);
    muxclient_lstate_t  *parent = lineGetState(parent_l, t);
    mux_parent_output_t *output = &parent->parent_state->output;
    lineRef(parent_l);
    line_t *writer_l = child->l;
    const size_t input_bytes   = sbufGetLength(input);
    const size_t queued_charge = output->charge;
    if (! muxEncodeSpliceBatch(lineGetBufferPool(parent_l),
                               input,
                               child->connection_id,
                               ! child->open_frame_submitted,
                               output,
                               ts->parent_write_limit))
    {
        LOGE("MuxClient: closing parent: complete splice batch admission refused "
             "(queued_charge_bytes=%zu, incoming_payload_bytes=%zu, parent_write_limit_charge_bytes=%u)",
             queued_charge,
             input_bytes,
             ts->parent_write_limit);
        muxclientHandleParentLoss(t, parent_l, true);
        lineUnref(parent_l);
        return false;
    }
    if (child->pressure)
    {
        child->pressure->committed += input_bytes;
        muxPressureCommit(&parent->parent_state->pressure, input_bytes);
        muxPressureOutput(&parent->parent_state->pressure);
    }
    child->open_frame_submitted = true;
    if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxclientNotifyParentGate(t, parent_l);
    }
    muxclientHoldWriter(t, parent_l, writer_l);
    muxclientDrainParentOutput(t, parent_l);
    lineUnref(parent_l);
    return true;
}
