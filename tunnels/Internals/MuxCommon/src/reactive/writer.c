#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"

/* WW keeps the Data item on the child line. The parent orders writers,
 * including an unopened child's empty Open/Close pair, without owning bytes. */
struct mux_writer_wait_s
{
    mux_writer_wait_t *prev, *next;
    mux_line_t        *child;
    bool               open_close;
};

static bool dataPaused(const mux_line_t *child)
{
    return child->parent->parent_state->output.sources_throttled || child->child_flow.peer_flow_paused ||
           child->child_flow.parent_write_paused;
}

static mux_line_t *firstEligible(const mux_line_t *parent)
{
    for (mux_writer_wait_t *wait = parent->parent_state->writer_head; wait; wait = wait->next)
    {
        mux_line_t *child = wait->child;
        if ((wait->open_close || ! dataPaused(child)) &&
            (lineCanStartWork(child->l, child->t) || tunnelFinishIsDeferred(child->t, child->l)))
            return child;
    }
    return NULL;
}

/* Wake only on changes to output, pressure or membership. WW coalesces
 * requests. Keep the FIFO position until the complete batch can enter. */
void muxReactiveWakeWriter(mux_line_t *parent)
{
    if (! muxParentActive(parent->t, parent->l))
        return;
    mux_line_t *child = firstEligible(parent);
    if (! child)
        return;

    const bool up = muxToCarrierUpstream(parent);
    if (! tunnelFinishIsDeferred(child->t, child->l))
        tunnelResumeInput(child->t, child->l, up);
    else if (! tunnelRequestTurn(child->t, child->l, up, true))
        tunnelFailLine(child->t, child->l);
}

static input_result_t waitForSpace(mux_line_t *child, bool open_close)
{
    mux_parent_state_t *state = child->parent->parent_state;
    if (! open_close && state->output.sources_throttled)
        muxHoldAdd(&state->local_holds, &child->child_flow);
    if (! child->writer)
    {
        mux_writer_wait_t *wait = memoryAllocateZero(sizeof(*wait));
        wait->child             = child;
        wait->open_close        = open_close;
        wait->prev              = state->writer_tail;
        if (wait->prev)
            wait->prev->next = wait;
        else
            state->writer_head = wait;
        state->writer_tail = wait;
        child->writer      = wait;
    }
    assert(child->writer->open_close == open_close);
    return kInputBlocked;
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
    tunnelCancelNotify(child->t, child->l, muxToCarrierUpstream(child->parent), kNotifyTurn);
    child->writer = NULL;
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
    if (! parent || child->close_state != kMuxChildCloseOpen || ! muxParentActive(child->t, parent->l))
        return;

    // A deferred child still owns a writer, but its source has left.
    if (parent->parent_state->output.sources_throttled)
        muxHoldAdd(&parent->parent_state->local_holds, &child->child_flow);
    muxReactiveWakeWriter(parent);
    if (! lineCanStartWork(child->l, child->t))
        return;
    // The Payload result independently holds any pending Data item.
    const bool upstream = muxToCarrierUpstream(parent);
    if (dataPaused(child))
        tunnelHoldInput(child->t, child->l, upstream);
    else
        tunnelReleaseInput(child->t, child->l, upstream);
}

static input_result_t failWrite(mux_line_t *child, mux_encode_result_t reason, size_t charge)
{
    // An unrepresentable payload or a failure before Open affects only
    // the child. An established batch that can never fit loses its carrier.
    if (child->open_frame_submitted && reason == kMuxEncodeLimit)
    {
        mux_line_t *parent       = child->parent;
        parent->parent_finishing = true;
        LOGW("Mux: complete encoded batch exceeds parent write limit (cid=%u charge=%zu limit=%u)",
             child->connection_id,
             charge,
             parent->parent_state->limits->parent_write_limit);
        tunnelFailLine(child->t, parent->l);
    }
    tunnelFailLine(child->t, child->l);
    return kInputReady;
}

/* Check the current item before taking it. A control can consume room
 * after a wake, and WW can compact the buffer while holding it. */
input_result_t muxReactiveWrite(mux_line_t *child, input_t *input)
{
    mux_line_t *parent = child->parent;
    // A zero-length item still owes Data. Only a child with no item
    // at Finish can use the combined Open/Close control.
    const bool open_close = ! inputHasItem(input);
    const bool open       = ! child->open_frame_submitted;
    assert(! open_close || (open && tunnelFinishIsDeferred(child->t, child->l)));
    if (! open_close && dataPaused(child))
        return waitForSpace(child, false);

    buffer_pool_t            *pool = lineGetBufferPool(child->l);
    mux_encoding_t            geometry;
    const mux_encode_result_t result =
        open_close ? muxMeasureEncoding(pool, NULL, true, &geometry) : muxMeasureInput(pool, input, open, &geometry);
    if (result != kMuxEncodeSuccess)
        return failWrite(child, result, 0);

    const mux_parent_state_t *state  = parent->parent_state;
    const size_t              limit  = state->limits->parent_write_limit;
    const size_t              record = tunnelQueuedEventSize();
    if (! muxOutputFits(0, geometry.charge, geometry.slots, record, limit))
        return failWrite(child, kMuxEncodeLimit, geometry.charge);

    mux_line_t *first = firstEligible(parent);
    if (first && first != child)
        return waitForSpace(child, open_close);

    const size_t charge = geometry.charge + geometry.slots * record;
    if (muxOutputCharge(&state->output) > limit - charge)
    {
        // A partial header alone cannot drain until we supply another frame.
        if (lineDrainableCost(parent->l, state->output.upstream).charge)
            return waitForSpace(child, open_close);
        return failWrite(child, kMuxEncodeLimit, charge);
    }

    muxReactiveForgetWriter(child);
    if (open_close)
    {
        child->close_state = kMuxChildCloseLocalPending;
        if (! muxReactiveSendClose(child->t, parent->l, child->connection_id, false))
            tunnelFailLine(child->t, child->l);
    }
    else
    {
        if (child->role->activity && inputLength(input))
            child->role->activity(child->t, child->l);
        muxReactiveSend(child, inputTake(input), &geometry);
    }
    return kInputReady;
}

void muxReactiveFinishTurn(mux_line_t *child)
{
    tunnel_t *t    = child->t;
    line_t   *line = child->l;
    assert(tunnelFinishIsDeferred(t, line));
    mux_line_t *parent = child->parent;
    input_t    *input  = tunnelInput(t, line, muxToCarrierUpstream(parent));
    if (! muxParentActive(t, parent->l))
    {
        // EOF can seal the carrier before its last read reaches Mux.
        // Leave Data to parent cleanup. Shutdown and an unsent empty
        // Open/Close pair have no remaining delivery to wait for.
        if (parent->parent_state->deferred->quiesced || ! inputHasItem(input))
            tunnelFailLine(t, line);
        return;
    }
    if (muxReactiveWrite(child, input) == kInputReady)
        tunnelCompleteFinish(t, line);
}

void muxReactiveFinishChild(mux_line_t *child)
{
    if (! child->parent || child->close_state != kMuxChildCloseOpen)
        return;
    const bool data = tunnelInputHasItem(child->t, child->l, muxToCarrierUpstream(child->parent));
    if (! data && child->open_frame_submitted)
        return; // Cleanup submits the established CID's Close.

    // Finish revokes ordinary resumes. Keep the writer's place, release
    // any Pause for the departed reader, then try the final Data or pair.
    tunnelDeferFinish(child->t, child->l);
    if (data)
        muxReactiveWireProgress(child);
    muxReactiveFinishTurn(child);
}
