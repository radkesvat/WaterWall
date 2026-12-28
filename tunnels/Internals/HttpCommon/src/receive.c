#include "HttpCommon/receive.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

enum
{
    kHttpReceiveQuantum      = kTunnelPayloadHandoffBytes / kHttpReceiveSliceBytes,
    kHttpReceiveCursorCharge = 8U << 20
};

sbuf_t *httpReceiveTakeSlice(sbuf_t **active, buffer_pool_t *pool)
{
    sbuf_t *buf = *active;
    if (sbufGetLength(buf) <= kHttpReceiveSliceBytes)
    {
        *active = NULL;
        return buf;
    }

    /* Split and HTTP/2 decoders can transfer every slice to a different
     * line in one receive. Allocate each 16 KiB slice separately to avoid
     * retaining a whole 32 or 64 KiB medium buffer for it. */
    sbuf_t *slice = sbufCreateWithPadding(kHttpReceiveSliceBytes, bufferpoolGetLargeBufferPadding(pool));
    sbufSetRecalculateChecksum(slice, sbufGetRecalculateChecksum(buf));
    sbufWriteLarge(slice, sbufGetRawPtr(buf), kHttpReceiveSliceBytes);
    sbufSetLength(slice, kHttpReceiveSliceBytes);
    sbufShiftRight(buf, kHttpReceiveSliceBytes);
    return slice;
}

bool httpReceiveSettle(buffer_stream_t *stream, size_t max_bytes)
{
    if (bufferstreamGetLength(stream) > max_bytes)
        return false;
    return bufferstreamSettleRetained(stream, kHttpReceiveStreamCharge);
}

void httpReceiveDestroy(http_receive_t *receive, buffer_pool_t *pool)
{
    httpReceiveUnlink(receive);
    if (receive->active != NULL)
        bufferpoolReuseBuffer(pool, receive->active);
    if (receive->websocket_body != NULL)
        bufferpoolReuseBuffer(pool, receive->websocket_body);
}

/* The initial batch can queue several bodies. Once held, even one
 * outstanding handoff or feedback event must settle before the next. */
static bool receiveTargetBusy(const http_receive_t *receive, const line_t *target, bool upstream)
{
    if (receive->held)
        return tunnelDeliveryPending(target, upstream);
    return tunnelPayloadBatchShouldYield(target, upstream, kHttpReceiveQuantum);
}

http_websocket_result_t httpReceiveWebSocketStep(http_receive_t *receive, http_websocket_decoder_t *decoder,
                                                 buffer_stream_t *stream, line_t *target, bool upstream, sbuf_t **out)
{
    if (receive->websocket_body != NULL)
    {
        *out                    = receive->websocket_body;
        receive->websocket_body = NULL;
    }
    else
    {
        const http_websocket_result_t result = httpWebSocketDecoderStep(decoder, stream, upstream, out);
        if (result != kHttpWebSocketData)
            return result;
    }
    if (receive->bodies >= kHttpReceiveQuantum || (target != NULL && receive->separate && ! receive->control_input &&
                                                   receiveTargetBusy(receive, target, upstream)))
    {
        receive->websocket_body = *out;
        *out                    = NULL;
        return kHttpWebSocketYield;
    }
    ++receive->bodies;
    return kHttpWebSocketData;
}

void httpReceiveUnlink(http_receive_t *receive)
{
    if (receive->target)
    {
        tunnelCancelNotify(receive->owner, receive->target, receive->upstream, kNotifyPressure | kNotifyDelivery);
        receive->target = NULL;
    }
}

void httpReceiveRetireSplit(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    /* Neither the body nor its consumer can hold the surviving writer. */
    tunnelCancelNotify(t, wire, upstream, kNotifyTurn | kNotifyIdle | kNotifyGateOpen | kNotifyPressure);
    httpReceiveDestroy(receive, lineGetBufferPool(wire));
    *receive = (http_receive_t) {0};
    tunnelReleaseInput(t, wire, upstream);
}

/* A separate consumer only needs to wake a free reader. The body cursor
 * has its own wake and control reads ignore inherited pressure. */
static void updateReader(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    if (receive->held)
        return;
    line_t *target = receive->target;
    if (target && ! receive->control_input && tunnelOutputOpen(t, target, upstream))
    {
        if (! tunnelNotifyPressure(t, target, upstream, false))
        {
            tunnelFailLine(t, wire);
            return;
        }
        if (tunnelConsumerPaused(t, target, upstream))
        {
            tunnelHoldPressure(t, wire, upstream);
            return;
        }
    }
    else if (target)
        tunnelCancelNotify(t, target, upstream, kNotifyPressure);
    tunnelReleaseInput(t, wire, upstream);
}

void httpReceiveTargetProgress(http_receive_t *receive)
{
    tunnel_t *t    = receive->owner;
    line_t   *wire = receive->wire;
    if (receive->held)
    {
        /* Recheck the body destination in the parser's own frame after
         * earlier wire reactions settle. Parked wire input needs us. */
        if (! tunnelNotifyIdle(t, wire, receive->upstream, true))
            tunnelFailLine(t, wire);
    }
    else if (tunnelDispatchAdmitCallback(wire, t))
        updateReader(receive, t, wire, receive->upstream);
}

void httpReceiveLink(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target, bool upstream)
{
    assert(target && target != wire && ! receive->target);
    receive->owner    = t;
    receive->wire     = wire;
    receive->target   = target;
    receive->upstream = upstream;
    httpReceiveTargetProgress(receive);
}

void httpReceiveControl(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool required)
{
    if (receive->control_input == required)
        return;
    receive->control_input = required;
    tunnelRequireControlInput(t, wire, upstream, required);
    updateReader(receive, t, wire, upstream);
    if (required && receive->held)
    {
        /* A reader parked on the body consumer can now be needed for
         * WINDOW_UPDATE. The wire may already hold those bytes. */
        if (receive->target)
            tunnelCancelNotify(t, receive->target, upstream, kNotifyDelivery | kNotifyPressure);
        tunnelCancelNotify(t, wire, upstream, kNotifyIdle | kNotifyGateOpen | kNotifyPressure);
        if (! tunnelRequestTurn(t, wire, upstream, true))
            tunnelFailLine(t, wire);
    }
}

static bool receiveCursorFits(const http_receive_t *receive)
{
    /* The unread wire suffix and one unsubmitted body share the cursor
     * limit. An exact body read can retain the original wire allocation.
     * A previously unmatched split prefix has its own waiting allowance. */
    const size_t wire_charge =
        ! receive->paired_prefix && receive->active != NULL ? sbufGetQueueCharge(receive->active) : 0;
    return wire_charge <= kHttpReceiveCursorCharge &&
           (receive->websocket_body == NULL ||
            sbufGetQueueCharge(receive->websocket_body) <= kHttpReceiveCursorCharge - wire_charge);
}

http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, unsigned slices)
{
    if (slices == 0)
        receive->bodies = 0;
    receive->separate = target != NULL && target != wire;

    const bool more = httpReceiveHasInput(receive);
    const bool limit      = more && (slices >= kHttpReceiveQuantum || (slices != 0 && receive->websocket_body != NULL));
    const bool needs_body = target != NULL && ! receive->control_input;
    const bool paused     = needs_body && more && (receive->held || limit) && tunnelConsumerPaused(t, target, upstream);
    /* A shared-line direction includes this reader's later input. Only
     * the immediate consumer can hold this reader's handoffs. */
    const bool busy = needs_body && (receive->separate ? receiveTargetBusy(receive, target, upstream)
                                                       : tunnelNeighborPayloadBlocked(t, wire, upstream));
    if (! limit && ! paused && ! busy)
        return kHttpReceiveReady;
    if (! receiveCursorFits(receive))
        return kHttpReceiveRejected;

    if (! receive->held)
    {
        if (receive->target)
            tunnelCancelNotify(t, receive->target, upstream, kNotifyPressure);
        receive->held = true;
        tunnelHoldInput(t, wire, upstream);
    }
    bool waiting;
    if (paused)
        waiting = tunnelNotifyPressure(t, target, upstream, true);
    else if (busy && receive->separate)
        waiting = tunnelNotifyDelivery(t, target, upstream, true);
    else if (busy)
        waiting = tunnelNotifyGateOpen(t, wire, upstream, true);
    else
        waiting = tunnelRequestTurn(t, wire, upstream, true);
    return waiting ? kHttpReceiveWaiting : kHttpReceiveRejected;
}

void httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    receive->draining      = false;
    receive->paired_prefix = false;
    if (receive->held)
    {
        receive->held = false;
        updateReader(receive, t, wire, upstream);
    }
}
