#include "MuxServer/parent.h"

#include "MuxCommon/reactive/encode.h"
#include "MuxCommon/reactive/retention.h"
#include "loggers/network_logger.h"

static muxserver_lstate_t *muxserverChildFromFlow(mux_child_flow_t *flow)
{
    return flow ? (muxserver_lstate_t *) ((uint8_t *) flow - offsetof(muxserver_lstate_t, child_flow)) : NULL;
}

/* Capture every allocation before the first callback: A may destroy B. */
static line_t **muxserverSnapshotChildren(tunnel_t *t, line_t *parent_l, bool local, size_t *count)
{
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    *count                     = local ? parent->parent_state->local_holds.count : parent->children_count;
    size_t bytes               = 0;
    if (! memoryTryComputeArraySize(*count, sizeof(line_t *), &bytes))
    {
        LOGE("MuxServer: child snapshot size is not representable");
        muxserverHandleParentLoss(t, parent_l, true);
        return NULL;
    }
    line_t            **lines = *count ? memoryAllocate(bytes) : NULL;
    muxserver_lstate_t *child =
        local ? muxserverChildFromFlow(parent->parent_state->local_holds.head) : parent->child_next;
    for (size_t i = 0; i < *count; ++i)
    {
        assert(child != NULL);
        lines[i] = child->l;
        lineRef(lines[i]);
        child = local ? muxserverChildFromFlow(child->child_flow.hold_next) : child->child_next;
    }
    assert(child == NULL);
    return lines;
}

static void muxserverNotifyParentGate(tunnel_t *t, line_t *parent_l)
{
    muxserver_lstate_t *parent = muxserverOutputParent(t, parent_l);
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
    line_t **lines = muxserverSnapshotChildren(t, parent_l, false, &count);
    if (count && ! lines)
        return;
    for (size_t i = 0; i < count; ++i)
    {
        if (muxserverParentActive(t, parent_l) && parent->parent_state->output.sources_throttled &&
            lineCanStartWork(lines[i], t))
        {
            muxserver_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxServerChildCloseOpen)
                discard muxserverPauseChildSource(t, parent_l, child, false, true);
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxserverOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.notifying = false;
}

static void muxserverWakeOutput(void *userdata);

static void muxserverReleaseLocalHolds(tunnel_t *t, line_t *parent_l)
{
    muxserver_lstate_t *parent             = lineGetState(parent_l, t);
    parent->parent_state->output.notifying = true;
    size_t   count;
    line_t **lines = muxserverSnapshotChildren(t, parent_l, true, &count);
    if (count && ! lines)
        return;
    bool releasing = true;
    for (size_t i = 0; i < count; ++i)
    {
        releasing =
            releasing && muxserverLocalReleaseReady(t, parent_l) && ! parent->parent_state->output.sources_throttled;
        if (releasing && lineCanStartWork(lines[i], t))
        {
            muxserver_lstate_t *child = lineGetState(lines[i], t);
            if (child->parent == parent && child->close_state == kMuxServerChildCloseOpen &&
                child->child_flow.parent_write_paused && ! child->child_flow.source_starting)
            {
                if (muxserverResumeChildSource(t, parent_l, child, false, true) &&
                    linePendingDispatchCount(lines[i]) != 0 && lineIsAlive(lines[i]))
                {
                    muxParentOutputDefer(&parent->parent_state->output, t, parent_l, lines[i], muxserverWakeOutput);
                    releasing = false;
                }
            }
        }
        lineUnref(lines[i]);
    }
    memoryFree(lines);
    parent = muxserverOutputParent(t, parent_l);
    if (parent)
    {
        parent->parent_state->output.notifying = false;
        if (muxserverParentActive(t, parent_l) && parent->parent_state->output.sources_throttled)
            muxserverNotifyParentGate(t, parent_l);
    }
}

static void muxserverHoldWriter(tunnel_t *t, line_t *parent_l, line_t *writer_l);

static void muxserverWakeOutput(void *userdata)
{
    mux_parent_output_t *output = userdata;
    muxserverReactiveDrain(output->owner, output->carrier);
}

void muxserverReactiveDrain(tunnel_t *t, line_t *parent_l)
{
    if (! muxserverParentActive(t, parent_l))
        return;
    muxserver_tstate_t *ts     = tunnelGetState(t);
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    if (muxParentOutputBusy(&parent->parent_state->output))
        return;
    lineRef(parent_l);
    parent->parent_state->output.pumping = true;
    while (muxserverParentActive(t, parent_l))
    {
        mux_parent_output_t *waiting = &parent->parent_state->output;
        if (! tunnelDispatchCanStartBatch(parent_l))
        {
            if (waiting->notify_pending || waiting->writer ||
                (! waiting->transport_paused &&
                 (waiting->sources_throttled || parent->parent_state->local_holds.count ||
                  bufferqueueGetEntryCount(&waiting->pending))))
                muxParentOutputDefer(waiting, t, parent_l, NULL, muxserverWakeOutput);
            break;
        }
        if (waiting->notify_pending && ! waiting->notifying)
        {
            muxserverNotifyParentGate(t, parent_l);
            continue;
        }
        if (waiting->writer != NULL)
        {
            line_t *writer  = waiting->writer;
            waiting->writer = NULL;
            muxserverHoldWriter(t, parent_l, writer);
            if (! muxserverParentActive(t, parent_l))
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
                muxserverReleaseLocalHolds(t, parent_l);
        }
        if (! muxserverParentActive(t, parent_l))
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
        tunnelPrevDownStreamPayload(t, parent_l, buf);
    }
    parent = muxserverOutputParent(t, parent_l);
    if (parent)
        parent->parent_state->output.pumping = false;
    lineUnref(parent_l);
}

/* Only a child Payload supplies a Data writer. Its frame protects it
 * throughout submission. An output wake borrows it only while linked. */
static void muxserverHoldWriter(tunnel_t *t, line_t *parent_l, line_t *writer_l)
{
    if (! writer_l || ! muxserverParentActive(t, parent_l) || ! lineCanStartWork(writer_l, t))
        return;
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    muxserver_lstate_t *writer = lineGetState(writer_l, t);
    if (writer->parent == parent && writer->close_state == kMuxServerChildCloseOpen &&
        (parent->parent_state->output.transport_paused || parent->parent_state->output.sources_throttled ||
         (! muxParentOutputBusy(&parent->parent_state->output) && ! tunnelDispatchCanStartBatch(parent_l) &&
          bufferqueueGetEntryCount(&parent->parent_state->output.pending))))
        discard muxserverPauseChildSource(t, parent_l, writer, false, true);
}

bool muxserverSendParentOutput(tunnel_t *t, line_t *parent_l, sbuf_t *buf, muxserver_lstate_t *child, uint8_t flag)
{
    muxserver_tstate_t *ts     = tunnelGetState(t);
    muxserver_lstate_t *parent = lineGetState(parent_l, t);
    buffer_pool_t      *pool   = lineGetBufferPool(parent_l);
    if (muxserverAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) || parent->parent_finishing)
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
            LOGE("MuxServer: parent write queue %s "
                 "(retained-charge=%zu candidate-charge=%zu limit=%u)",
                 reason,
                 output->charge,
                 candidate_charge,
                 ts->parent_write_limit);
            bufferpoolReuseBuffer(pool, buf);
            muxserverHandleParentLoss(t, parent_l, true);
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
                                 false);
    if (child != NULL)
    {
        if (flag == kMuxFlagFlowPause)
            child->flow_paused_sent = true;
        if (flag == kMuxFlagFlowResume)
            child->flow_paused_sent = false;
    }
    if (direct)
    {
        /* An asynchronous Pause belongs to the writer which was admitted
         * before it. Unlink clears the borrowed association. */
        output->writer  = writer_l;
        output->pumping = true;
        tunnelPrevDownStreamPayload(t, parent_l, buf);
        parent = muxserverOutputParent(t, parent_l);
        if (parent)
            parent->parent_state->output.pumping = false;
    }
    else if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxserverNotifyParentGate(t, parent_l);
    }
    muxserverHoldWriter(t, parent_l, writer_l);
    muxserverReactiveDrain(t, parent_l);
    const bool alive = muxserverOutputParent(t, parent_l) != NULL;
    lineUnref(parent_l);
    return alive;
}

void muxserverSendSpliceBatch(tunnel_t *t, line_t *parent_l, sbuf_t *input, muxserver_lstate_t *child)
{
    muxserver_tstate_t  *ts     = tunnelGetState(t);
    muxserver_lstate_t  *parent = lineGetState(parent_l, t);
    mux_parent_output_t *output = &parent->parent_state->output;
    lineRef(parent_l);
    line_t *writer_l = child->l;
    const size_t input_bytes   = sbufGetLength(input);
    const size_t queued_charge = output->charge;
    if (! muxEncodeSpliceBatch(
            lineGetBufferPool(parent_l), input, child->connection_id, false, output, ts->parent_write_limit))
    {
        LOGE("MuxServer: closing parent: complete splice batch admission refused "
             "(queued_charge_bytes=%zu, incoming_payload_bytes=%zu, parent_write_limit_charge_bytes=%u)",
             queued_charge,
             input_bytes,
             ts->parent_write_limit);
        muxserverHandleParentLoss(t, parent_l, true);
        lineUnref(parent_l);
        return;
    }
    if (child->pressure)
    {
        child->pressure->committed += input_bytes;
        muxPressureCommit(&parent->parent_state->pressure, input_bytes);
        muxPressureOutput(&parent->parent_state->pressure);
    }
    /* Complete parent ownership precedes gate callbacks. */
    if (output->charge >= ts->parent_write_pause_threshold && ! output->sources_throttled)
    {
        muxParentOutputSetThrottled(output, true, wloopNowLoopRunTime(getWorkerLoop(lineGetWID(parent_l))));
        muxserverNotifyParentGate(t, parent_l);
    }
    muxserverHoldWriter(t, parent_l, writer_l);
    muxserverReactiveDrain(t, parent_l);
    lineUnref(parent_l);
}
