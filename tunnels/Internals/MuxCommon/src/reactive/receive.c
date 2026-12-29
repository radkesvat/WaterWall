#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

enum
{
    kReceiveOperations = 64,
    kReceiveCharge     = 4 * kMuxMaxDataFrameLength
};

static void runParser(void *userdata)
{
    mux_line_t *parent = userdata;
    tunnel_t   *t         = parent->t;
    line_t     *carrier   = parent->l;
    const bool  up        = ! muxToCarrierUpstream(parent);
    const bool  finishing = parent->parent_state->receive_finishing;
    if (! finishing && tunnelInputHeld(t, carrier, up))
    {
        // WW applies the result to the original blocked operation.
        tunnelResumeInput(t, carrier, up);
        return;
    }
    // A gate opening can make an incomplete body streamable before the
    // next read. An authorized drain can also finish a yielded batch.
    stream_input_t *stream = inputStream(tunnelInput(t, carrier, up));
    if (muxReactiveReceive(parent, stream) == kInputReady && finishing && tunnelFinishIsDeferred(t, carrier))
        tunnelCompleteFinish(t, carrier);
}

static void wakeParser(void *userdata)
{
    mux_line_t *parent = userdata;
    discard     tunnelRunDrain(&parent->parent_state->parser, runParser, parent);
}

/* Only the independent parser turn can hold this carrier. A blocked
 * child or an incomplete frame still needs later carrier reads. */
static void scheduleParser(mux_line_t *parent)
{
    mux_parent_state_t *state = parent->parent_state;
    if (wloopDeferPending(&state->continuation))
        return;
    if (! tunnelRetainDrain(parent->t, parent->l, &state->parser) ||
        ! wloopDefer(getCurrentWorkerLoop(), &state->continuation, wakeParser, parent))
    {
        tunnelCancelDrain(&state->parser);
        tunnelFailLine(parent->t, parent->l);
        return;
    }
}

static void releaseAssembly(mux_parent_state_t *state)
{
    bufferbudgetReleaseCharge(&state->receive->budget, state->assembly_charge);
    state->assembly_charge = 0;
}

void muxReactiveReleaseInput(mux_parent_state_t *state)
{
    if (wloopDeferPending(&state->continuation))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &state->continuation);
    tunnelCancelDrain(&state->parser);
    releaseAssembly(state);
}

static bool canStreamPartial(mux_line_t *child, bool upstream)
{
    // Keep the first service frame whole. For later split frames
    // avoid one retained allocation per tiny read behind a gate.
    return (! upstream || child->first_data_delivered) && ! linePayloadParked(child->l, upstream) &&
           ! tunnelNeighborPayloadBlocked(child->t, child->l, upstream);
}

/* A known frame still obligates the service even if all available
 * prefixes have left WW, or its first body is still in assembly. */
bool muxReactiveHasPendingData(const mux_line_t *child)
{
    if (! child->binding)
        return false;
    const mux_parent_state_t *state = child->parent->parent_state;
    return state->reading_frame && ! state->discard_frame && state->read_remaining &&
           state->read_frame.flags == kMuxFlagData && state->read_frame.cid == child->connection_id;
}

void muxReactiveRevisit(mux_line_t *child, bool upstream)
{
    mux_line_t               *parent = child->parent;
    if (muxReactiveHasPendingData(child) && tunnelInputBytes(parent->t, parent->l, upstream) &&
        (tunnelStreamReaderGone(child->t, child->l, upstream) || canStreamPartial(child, upstream)))
        scheduleParser(parent);
}

static void control(mux_line_t *parent, mux_line_t *child, mux_frame_t frame)
{
    const mux_role_t *role    = parent->role;
    tunnel_t         *t       = parent->t;
    line_t           *carrier = parent->l;
    const bool        client  = muxToCarrierUpstream(parent);
    if (frame.flags == kMuxFlagClose)
    {
        if (child && child->close_state == kMuxChildCloseOpen)
            muxReactiveCloseChild(child);
        return;
    }
    // A clean EOF can seal this edge before ordered input and Finish enter.
    // Existing CIDs can receive their bytes. No new service or carrier write.
    if (! muxParentActive(t, carrier))
        return;

    if (frame.flags == kMuxFlagPing || frame.flags == kMuxFlagPong)
    {
        if (! parent->parent_state->keepalive || (! client && frame.flags == kMuxFlagPong))
            return;
        if (frame.length)
        {
            LOGW("Mux: keepalive control must have an empty body");
            tunnelFailLine(t, carrier);
            return;
        }
        if (! client)
        {
            sbuf_t *pong = muxControlFrame(t, carrier, frame.cid, kMuxFlagPong, false);
            discard muxSendParentOutput(t, carrier, pong, NULL, kMuxFlagPong);
        }
        else if (frame.flags == kMuxFlagPong)
            role->pong(t, carrier, frame.cid);
        return;
    }

    if (frame.flags == kMuxFlagOpen && ! client)
    {
        role->open(t, carrier, frame.cid);
        return;
    }
    if (! child || child->close_state != kMuxChildCloseOpen)
        return;
    // A final write can still need the peer to resume it. Only feedback
    // for that drain survives Finish. Incoming Data still requires an active child.
    const bool feedback = frame.flags == kMuxFlagFlowPause || frame.flags == kMuxFlagFlowResume;
    if (feedback && tunnelFinishIsDeferred(t, child->l))
    {
        if (! tunnelInputHasItem(t, child->l, client) || ! tunnelDispatchHasTime(child->l))
            return;
    }
    else if (! tunnelDispatchAdmitCallback(child->l, t))
        return;
    if (child->pressure && feedback)
        muxPressurePeer(&parent->parent_state->pressure,
                        &child->pressure->child,
                        frame.cid,
                        frame.flags,
                        child->pressure->committed);
    switch (frame.flags)
    {
    case kMuxFlagOpen:
        LOGE("MuxClient: unexpected Open for cid %u", frame.cid);
        break;
    case kMuxFlagFlowPause:
    case kMuxFlagFlowResume:
        muxReactivePeerPressure(child, frame.flags == kMuxFlagFlowPause);
        break;
    }
}

static void loseIncompleteFrame(mux_line_t *parent, stream_input_t *stream)
{
    mux_parent_state_t *state = parent->parent_state;
    mux_line_t         *child = muxFindChildByConnectionId(parent, state->read_frame.cid);
    state->discard_frame      = true;
    const size_t held         = streamAvailable(stream);
    assert(held < state->read_remaining);
    if (held)
        streamConsume(stream, held);
    state->read_remaining -= held;
    if (child)
        tunnelFailLine(parent->t, child->l);
}

/* WW pays for carrier input on its own line. The same retained storage
 * must fit the configured group capacity alongside decoded child input.
 * Transfer this reservation on every turn, even when only a header remains. */
static bool settleAssembly(mux_line_t *parent, stream_input_t *stream, bool yielded)
{
    mux_parent_state_t *state           = parent->parent_state;
    const bool          incomplete_data = state->reading_frame && state->read_frame.flags == kMuxFlagData &&
                                 streamAvailable(stream) < state->read_remaining;
    if (! yielded && state->receive_finishing)
    {
        if (incomplete_data && ! state->discard_frame)
            loseIncompleteFrame(parent, stream);
        else if (streamAvailable(stream) || (state->reading_frame && ! state->discard_frame))
            return false;
    }
    buffer_budget_t *budget = &state->receive->budget;
    const size_t     room   = bufferbudgetGetLimits(budget).charge - bufferbudgetGetUsage(budget).charge;
    if (! streamSettle(stream, room))
    {
        if (! incomplete_data || parent->l->aborting)
            return false;
        loseIncompleteFrame(parent, stream);
        return true;
    }
    const size_t charge = streamRetainedCost(stream).charge;
    if (! bufferbudgetTryAcquire(budget, (buffer_budget_cost_t) {.charge = charge}))
        return false;
    state->assembly_charge = charge;
    return true;
}

input_result_t muxReactiveReceive(mux_line_t *parent, stream_input_t *stream)
{
    tunnel_t           *t          = parent->t;
    line_t             *carrier    = parent->l;
    const bool          upstream   = ! muxToCarrierUpstream(parent);
    const mux_role_t   *role       = parent->role;
    mux_parent_state_t *state      = parent->parent_state;
    unsigned            operations = 0;
    size_t              charge     = 0;
    bool                yielded    = false;

    releaseAssembly(state);
    while (! carrier->aborting && (! parent->parent_finishing || state->receive_finishing))
    {
        if (! state->reading_frame)
        {
            if (streamAvailable(stream) < kMuxFrameLength)
                break;
            const uint8_t *header = streamPeek(stream, kMuxFrameLength);
            if (! header)
                return kInputReady;
            if (UNLIKELY(muxInspectHeader(header, &state->read_frame) == kMuxPeekInvalidLength))
            {
                muxLogRejectedReactiveHeader(upstream ? "MuxServer" : "MuxClient",
                                             muxNodeLabel(tunnelGetNode(t)),
                                             header,
                                             state->read_frame.length);
                tunnelFailLine(t, carrier);
                return kInputReady;
            }
            streamConsume(stream, kMuxFrameLength);
            state->reading_frame  = true;
            state->read_remaining = state->read_frame.length;
            state->discard_frame  = false;
        }

        const mux_frame_t frame = state->read_frame;
        mux_line_t       *child = muxFindChildByConnectionId(parent, frame.cid);
        if (frame.flags == kMuxFlagData &&
            (! child || child->close_state != kMuxChildCloseOpen || ! tunnelDispatchAdmitCallback(child->l, t) ||
             tunnelStreamReaderGone(t, child->l, upstream)))
            state->discard_frame = true;
        const uint32_t count = (uint32_t) min(streamAvailable(stream), (size_t) state->read_remaining);
        if (! count && state->read_remaining)
            break;
        const bool finished = count == state->read_remaining;
        const bool deliver  = frame.flags == kMuxFlagData && ! state->discard_frame && count;
        if (deliver && ! finished)
        {
            // A gate change can revisit this same incomplete body
            // without a fresh carrier read. Count each arrival once.
            if (role->activity && ! state->receive_finishing && count > state->read_observed)
            {
                state->read_observed = count;
                role->activity(t, child->l);
            }
            if (state->receive_finishing || ! canStreamPartial(child, upstream))
                break;
        }

        if (operations >= kReceiveOperations || charge >= kReceiveCharge)
        {
            yielded = true;
            break;
        }
        ++operations;
        // Publish progress before a callback can resume, close or detach.
        state->read_remaining -= count;
        state->read_observed = 0;
        state->reading_frame = ! finished;
        if (! deliver)
        {
            if (count)
                streamConsume(stream, count);
            if (finished && frame.flags != kMuxFlagData)
            {
                control(parent, child, frame);
                // Open refusal and last-child retirement can explicitly
                // close this very parser, even inside its Payload frame.
                if (! lineTunnelIsAttached(carrier, t))
                    return kInputReady;
            }
            continue;
        }
        if (finished && role->activity && ! state->receive_finishing)
            role->activity(t, child->l);
        child->first_data_delivered = true;
        sbuf_t *body                = streamTakeBytes(stream, count);
        if (! body)
        {
            tunnelFailLine(t, child->l);
            return kInputReady;
        }
        body = muxPrepareQueuedPayload(lineGetBufferPool(carrier), body);
        charge += sbufGetQueueCharge(body);
        if (child->pressure)
            child->pressure->decoded += count;
        if (upstream)
            tunnelNextUpstreamPayload(t, child->l, body);
        else
            tunnelPrevDownstreamPayload(t, child->l, body);
    }

    if (carrier->aborting || (parent->parent_finishing && ! state->receive_finishing))
        return kInputReady;
    if (! settleAssembly(parent, stream, yielded))
    {
        LOGW("Mux: truncated carrier input or receive budget exceeded (bytes=%zu limit=%u)",
             streamAvailable(stream),
             state->limits->parent_buffer_limit);
        tunnelFailLine(t, carrier);
        return kInputReady;
    }
    if (! yielded)
        return kInputReady;
    scheduleParser(parent);
    return kInputBlocked;
}

void muxReactiveFinishInput(mux_line_t *parent)
{
    mux_parent_state_t *state = parent->parent_state;
    state->receive_finishing  = true;
    if (state->deferred->quiesced)
        return;
    tunnel_t  *t       = parent->t;
    line_t    *carrier = parent->l;
    const bool up      = ! muxToCarrierUpstream(parent);
    if (wloopDeferPending(&state->continuation) ||
        muxReactiveReceive(parent, inputStream(tunnelInput(t, carrier, up))) == kInputBlocked)
        tunnelDeferFinish(t, carrier);
}
