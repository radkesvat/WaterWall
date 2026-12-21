#include "MuxCommon/mux_line.h"

#include "MuxCommon/reactive/retention.h"
#include "loggers/network_logger.h"

static bool retainsData(const mux_line_t *child)
{
    return child->paused || child->deferred_close.line || bufferqueueGetEntryCount(&child->pending_child_data);
}

static bool control(mux_line_t *parent, mux_line_t *child, mux_frame_t frame, bool keepalive)
{
    const mux_role_t *role    = parent->role;
    tunnel_t         *t       = parent->t;
    line_t           *carrier = parent->l;
    const bool        client  = muxToCarrierUpstream(parent);
    if (frame.flags == kMuxFlagPing || frame.flags == kMuxFlagPong)
    {
        if (! keepalive || (! client && frame.flags == kMuxFlagPong))
            return true;
        if (frame.length)
        {
            LOGW("Mux: keepalive control must have an empty body");
            role->loss(t, carrier, true);
            return false;
        }
        if (! client)
        {
            sbuf_t *pong = muxControlFrame(t, carrier, frame.cid, kMuxFlagPong, false);
            return muxSendParentOutput(t, carrier, pong, NULL, kMuxFlagPong);
        }
        if (frame.flags == kMuxFlagPong)
            role->pong(t, carrier, frame.cid);
        return true;
    }

    if (frame.flags == kMuxFlagOpen && ! client)
    {
        role->open(t, carrier, frame.cid);
        return true;
    }
    if (! child || child->close_state != kMuxChildCloseOpen)
        return true;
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
    case kMuxFlagClose:
        muxRemoveLocalHold(child);
        child->close_state = kMuxChildClosePeerDraining;
        return role->peer_close(t, carrier, child);
    case kMuxFlagFlowPause:
        return muxPauseChildSource(t, carrier, child, true, false);
    case kMuxFlagFlowResume:
        return muxResumeChildSource(t, carrier, child, true, false);
    }
    return true;
}

static void receive(mux_line_t *parent, sbuf_t *buf, bool keepalive)
{
    tunnel_t           *t        = parent->t;
    line_t             *carrier  = parent->l;
    const bool          upstream = ! muxToCarrierUpstream(parent);
    const mux_role_t   *role     = parent->role;
    mux_parent_state_t *state    = parent->parent_state;
    splice_stream_t    *stream   = state->read_stream;
    mux_receive_batch_t batch    = {0};

    // Append first so a nested input follows every older carrier byte.
    if (buf && UNLIKELY(! splicestreamPush(stream, buf)))
    {
        role->loss(t, carrier, true);
        return;
    }
    while (muxParentActive(t, carrier))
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
                role->loss(t, carrier, true);
                return;
            }
            if (result == kMuxPeekNeedMore)
                break;
            state->reading_frame  = true;
            state->read_remaining = state->read_frame.length;
            state->discard_frame  = false;
        }

        const mux_frame_t frame = state->read_frame;
        mux_line_t       *child = muxFindChildByConnectionId(parent, frame.cid);
        if (frame.flags == kMuxFlagData && (! child || child->close_state != kMuxChildCloseOpen))
            state->discard_frame = true;
        const uint32_t count = (uint32_t) min(splicestreamBodyBytes(stream), (size_t) state->read_remaining);
        if (! count && state->read_remaining)
            break;
        const bool finished = count == state->read_remaining;
        const bool deliver  = frame.flags == kMuxFlagData && ! state->discard_frame && count;
        if (deliver)
        {
            if (! upstream || ! child->paused)
                discard role->defer_input(t, child);
            if (role->activity)
                role->activity(t, child->l);
            // The service must see the first client handshake as a whole
            // frame. Retained frames also need only one queue entry.
            if (! finished && ((upstream && ! child->first_data_delivered) || retainsData(child)))
                break;
        }

        // Publish progress before a callback can resume, close or detach.
        state->read_remaining -= count;
        state->reading_frame = ! finished;
        if (! deliver)
        {
            splicestreamDiscardFrameChunk(stream, count, finished);
            if (finished && frame.flags != kMuxFlagData && ! control(parent, child, frame, keepalive))
                return;
            continue;
        }
        child->first_data_delivered = true;
        sbuf_t *body =
            splicestreamMoveFrameChunk(stream, bufferpoolGetSpliceBuffer(lineGetBufferPool(carrier)), count, finished);
        if (child->pressure)
            child->pressure->decoded += count;
        if (retainsData(child) || ! muxTakeFreshDelivery(&batch, child->l, upstream, body))
        {
            if (! muxQueueChildPayload(child, body))
                return;
        }
        else if (upstream)
            tunnelNextUpStreamPayload(t, child->l, body);
        else
            tunnelPrevDownStreamPayload(t, child->l, body);
    }

    if (muxOutputParent(t, carrier) && UNLIKELY(splicestreamLength(stream) > kMuxMaxBufferedFrameLength))
    {
        LOGW("Mux: carrier input overflow (size=%zu limit=%zu)",
             splicestreamLength(stream),
             (size_t) kMuxMaxBufferedFrameLength);
        role->loss(t, carrier, true);
    }
}

void muxReactiveReceive(mux_line_t *parent, sbuf_t *buf, bool keepalive)
{
    tunnel_t *t       = parent->t;
    line_t   *carrier = parent->l;
    assert(! parent->parent_state->deferred->quiesced && ! parent->parent_finishing);
    lineRef(carrier);
    ++parent->parent_state->receive_depth;
    receive(parent, buf, keepalive);
    if (muxOutputParent(t, carrier))
    {
        assert(parent->parent_state->receive_depth != 0);
        --parent->parent_state->receive_depth;
        if (! parent->parent_state->deferred->quiesced)
            discard muxEnforceParentReceiveLimit(t, carrier);
    }
    lineUnref(carrier);
}

void muxDeliverKeptChildData(mux_line_t *parent, mux_cid_t cid, bool keepalive)
{
    if (! muxParentActive(parent->t, parent->l))
        return;
    // A nested Resume leaves this work to the active receive loop.
    const mux_parent_state_t *state = parent->parent_state;
    if (! state->receive_depth && state->reading_frame && state->read_frame.flags == kMuxFlagData &&
        state->read_frame.cid == cid && splicestreamBodyBytes(state->read_stream))
        muxReactiveReceive(parent, NULL, keepalive);
}
