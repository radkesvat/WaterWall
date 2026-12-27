#include "MuxCommon/mux_line.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

enum
{
    kReceiveOperations = 64,
    kReceiveCharge     = 4 * kMuxMaxDataFrameLength
};

static bool receive(mux_line_t *parent);

static void runParser(void *userdata)
{
    mux_line_t *parent = userdata;
    if (receive(parent))
    {
        if (parent->parent_state->receive_finishing)
            tunnelCompleteFinish(parent->t, parent->l);
        else if (muxToCarrierUpstream(parent))
            tunnelUnblockDownstreamPayload(parent->t, parent->l);
        else
            tunnelUnblockUpstreamPayload(parent->t, parent->l);
    }
}

static void wakeParser(void *userdata)
{
    mux_line_t *parent = userdata;
    discard     tunnelRunDrain(&parent->parent_state->parser, runParser, parent);
}

/* Bound each decoding turn even for empty frames. A short local input
 * gate keeps later batches in order. It never waits on a child or stops
 * carrier reads for a blocked destination. */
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
    if (! state->receive_finishing)
    {
        if (muxToCarrierUpstream(parent))
            tunnelBlockDownstreamPayload(parent->t, parent->l);
        else
            tunnelBlockUpstreamPayload(parent->t, parent->l);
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
    const mux_parent_state_t *state  = parent->parent_state;
    if (! state->receive_depth && muxReactiveHasPendingData(child) && splicestreamBodyBytes(state->read_stream) &&
        (tunnelOutputSealed(child->t, child->l, upstream) || canStreamPartial(child, upstream)))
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
    if (! child || child->close_state != kMuxChildCloseOpen || ! tunnelDispatchAdmitCallback(child->l, t))
        return;
    if (child->pressure && (frame.flags == kMuxFlagFlowPause || frame.flags == kMuxFlagFlowResume))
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

static void loseIncompleteFrame(mux_line_t *parent)
{
    mux_parent_state_t *state = parent->parent_state;
    mux_line_t         *child = muxFindChildByConnectionId(parent, state->read_frame.cid);
    state->discard_frame      = true;
    const size_t held         = splicestreamBodyBytes(state->read_stream);
    assert(held < state->read_remaining);
    splicestreamDiscardFrameChunk(state->read_stream, held, false);
    state->read_remaining -= held;
    if (child)
        tunnelFailLine(parent->t, child->l);
}

/* Assembly is uncharged only during the parser's active turn. Each
 * extracted chunk transfers to WW once. At yield, all remaining capacity
 * competes with the bound child directions under the same hard limit. */
static bool settleAssembly(mux_line_t *parent, bool yielded)
{
    mux_parent_state_t *state           = parent->parent_state;
    splice_stream_t    *stream          = state->read_stream;
    const bool          incomplete_data = state->reading_frame && state->read_frame.flags == kMuxFlagData &&
                                 splicestreamBodyBytes(stream) < state->read_remaining;
    if (! yielded)
    {
        if (splicestreamLength(stream) > kMuxMaxBufferedFrameLength)
            return false;
        if (state->receive_finishing && incomplete_data && ! state->discard_frame)
            loseIncompleteFrame(parent);
    }
    buffer_budget_t *budget = &state->receive->budget;
    const size_t     room   = bufferbudgetGetLimits(budget).charge - bufferbudgetGetUsage(budget).charge;
    if (! splicestreamSettleCharge(stream, room))
    {
        if (! incomplete_data)
            return false;
        loseIncompleteFrame(parent);
    }
    const size_t charge = splicestreamCharge(stream);
    if (! bufferbudgetTryAcquire(budget, (buffer_budget_cost_t) {.charge = charge}))
        return false;
    state->assembly_charge = charge;
    return true;
}

static bool receive(mux_line_t *parent)
{
    tunnel_t           *t        = parent->t;
    line_t             *carrier  = parent->l;
    const bool          upstream = ! muxToCarrierUpstream(parent);
    const mux_role_t   *role     = parent->role;
    mux_parent_state_t *state    = parent->parent_state;
    splice_stream_t    *stream   = state->read_stream;
    unsigned            operations = 0;
    size_t              charge     = 0;
    bool                yielded    = false;

    assert(! state->receive_depth);
    ++state->receive_depth;
    releaseAssembly(state);
    while (! carrier->aborting && (! parent->parent_finishing || state->receive_finishing))
    {
        if (! state->reading_frame)
        {
            const mux_peek_result_t result = muxPeekFrameHeader(stream, &state->read_frame);
            if (UNLIKELY(result == kMuxPeekInvalidLength))
            {
                muxLogRejectedReactiveHeader(upstream ? "MuxServer" : "MuxClient",
                                             muxNodeLabel(tunnelGetNode(t)),
                                             stream,
                                             state->read_frame.length);
                --state->receive_depth;
                tunnelFailLine(t, carrier);
                return false;
            }
            if (result == kMuxPeekNeedMore)
                break;
            state->reading_frame  = true;
            state->read_remaining = state->read_frame.length;
            state->discard_frame  = false;
        }

        const mux_frame_t frame = state->read_frame;
        mux_line_t       *child = muxFindChildByConnectionId(parent, frame.cid);
        if (frame.flags == kMuxFlagData &&
            (! child || child->close_state != kMuxChildCloseOpen || ! tunnelDispatchAdmitCallback(child->l, t) ||
             tunnelOutputSealed(t, child->l, upstream)))
            state->discard_frame = true;
        const uint32_t count = (uint32_t) min(splicestreamBodyBytes(stream), (size_t) state->read_remaining);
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
            splicestreamDiscardFrameChunk(stream, count, finished);
            if (finished && frame.flags != kMuxFlagData)
            {
                control(parent, child, frame);
                // Open refusal and last-child retirement can explicitly
                // close this very parser, even inside its Payload frame.
                if (! lineTunnelIsAttached(carrier, t))
                    return false;
            }
            continue;
        }
        if (finished && role->activity && ! state->receive_finishing)
            role->activity(t, child->l);
        child->first_data_delivered = true;
        sbuf_t *body =
            splicestreamMoveFrameChunk(stream, bufferpoolGetSpliceBuffer(lineGetBufferPool(carrier)), count, finished);
        body = muxPrepareQueuedPayload(lineGetBufferPool(carrier), body);
        charge += sbufGetQueueCharge(body);
        if (child->pressure)
            child->pressure->decoded += count;
        if (upstream)
            tunnelNextUpstreamPayload(t, child->l, body);
        else
            tunnelPrevDownstreamPayload(t, child->l, body);
    }

    --state->receive_depth;
    if (carrier->aborting || (parent->parent_finishing && ! state->receive_finishing))
        return false;
    if (! settleAssembly(parent, yielded))
    {
        LOGW("Mux: carrier input cannot fit the receive budget (charge=%zu limit=%u)",
             splicestreamCharge(stream),
             state->limits->parent_buffer_limit);
        tunnelFailLine(t, carrier);
        return false;
    }
    if (yielded)
        scheduleParser(parent);
    return ! yielded;
}

void muxReactiveReceive(mux_line_t *parent, sbuf_t *buf)
{
    mux_parent_state_t *state = parent->parent_state;
    assert(! state->deferred->quiesced && ! parent->parent_finishing);
    if (UNLIKELY(! splicestreamPush(state->read_stream, buf)))
    {
        tunnelFailLine(parent->t, parent->l);
        return;
    }
    if (! state->receive_depth)
        discard receive(parent);
}

void muxReactiveFinishInput(mux_line_t *parent)
{
    mux_parent_state_t *state = parent->parent_state;
    state->receive_finishing  = true;
    if (state->deferred->quiesced)
        return;
    if (wloopDeferPending(&state->continuation) || ! receive(parent))
        tunnelDeferFinish(parent->t, parent->l);
}
