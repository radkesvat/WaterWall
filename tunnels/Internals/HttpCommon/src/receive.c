#include "HttpCommon/receive.h"
#include "tunnel_admission.h"
#include "tunnel_pressure.h"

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
    tunnelCancelFeedback(&receive->wake);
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

static void updatePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    const bool pause = receive->held || (receive->paused && ! receive->control_input);
    if (receive->pause_sent == pause || ! tunnelCanSend(t, wire, ! upstream) ||
        (! pause && tunnelFeedbackPending(&receive->wake)))
        return;
    receive->pause_sent = pause;
    if (upstream)
        tunnelPrevDownstreamPressure(t, wire, pause);
    else
        tunnelNextUpstreamPressure(t, wire, pause);
}

void httpReceiveRetireSplit(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    /* Each terminal writer can be waiting on the other reader's Pause.
     * The retired leg discards later input and needs no delivery wake. */
    const bool held       = receive->held;
    const bool pause_sent = receive->pause_sent;
    httpReceiveDestroy(receive, lineGetBufferPool(wire));
    *receive = (http_receive_t) {.pause_sent = pause_sent};
    if (held)
        (upstream ? tunnelUnblockUpstreamPayload : tunnelUnblockDownstreamPayload)(t, wire);
    updatePressure(receive, t, wire, upstream);
}

static void wakeReader(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, TunnelFeedbackFn resume)
{
    if (receive->held && ! tunnelFeedbackPending(&receive->wake) &&
        ! tunnelDecide(t, wire, upstream, kTunnelDecisionReady, true, &receive->wake, resume, lineGetState(wire, t)))
        tunnelFailLine(t, wire);
}

void httpReceivePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool paused,
                         TunnelFeedbackFn resume)
{
    receive->paused = paused;
    updatePressure(receive, t, wire, upstream);
    if (! paused)
        wakeReader(receive, t, wire, upstream, resume);
}

void httpReceiveControl(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool required,
                        TunnelFeedbackFn resume)
{
    if (receive->control_input == required)
        return;
    receive->control_input = required;
    updatePressure(receive, t, wire, upstream);
    if (required && receive->held)
    {
        /* A reader parked on the body consumer can now be needed for
         * WINDOW_UPDATE. The wire may already hold those bytes. */
        tunnelCancelFeedback(&receive->wake);
        wakeReader(receive, t, wire, upstream, resume);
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
                                       bool upstream, unsigned slices, TunnelFeedbackFn resume)
{
    if (slices == 0)
        receive->bodies = 0;
    receive->separate = target != NULL && target != wire;

    const bool more = httpReceiveHasInput(receive);
    const bool limit      = more && (slices >= kHttpReceiveQuantum || (slices != 0 && receive->websocket_body != NULL));
    const bool needs_body = target != NULL && ! receive->control_input;
    const bool paused     = needs_body && receive->paused && more && (receive->held || limit);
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
        /* A replay can renew the same hold before the earlier cursor's
         * pending producer release. The reader now needs the wake. */
        tunnelCancelFeedback(&receive->wake);
        receive->held = true;
        if (upstream)
            tunnelBlockUpstreamPayload(t, wire);
        else
            tunnelBlockDownstreamPayload(t, wire);
        updatePressure(receive, t, wire, upstream);
    }
    if (paused)
        return kHttpReceiveWaiting;
    if (tunnelFeedbackPending(&receive->wake))
        return kHttpReceiveWaiting;
    if (busy && receive->separate)
    {
        if (! tunnelAfterLinkedPayloadFor(
                t, wire, target, upstream, true, &receive->wake, resume, lineGetState(wire, t)))
            return kHttpReceiveRejected;
    }
    else if (! tunnelDecide(t,
                            wire,
                            upstream,
                            busy ? kTunnelDecisionWritable : kTunnelDecisionReady,
                            true,
                            &receive->wake,
                            resume,
                            lineGetState(wire, t)))
        return kHttpReceiveRejected;
    return kHttpReceiveWaiting;
}

void httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, TunnelFeedbackFn release)
{
    receive->draining      = false;
    receive->paired_prefix = false;
    if (receive->held)
    {
        receive->held = false;
        if (upstream)
            tunnelUnblockUpstreamPayload(t, wire);
        else
            tunnelUnblockDownstreamPayload(t, wire);
    }

    /* A completed cursor releases its input immediately. Reuse its
     * wake to settle in-flight wire input and the final body's feedback
     * before sending the one matching Resume on a live edge. */
    if (! receive->pause_sent || (receive->paused && ! receive->control_input) ||
        tunnelFeedbackPending(&receive->wake) || ! tunnelCanSend(t, wire, ! upstream))
        return;
    const bool pending = tunnelReceiverPayloadPending(t, wire, upstream);
    if (pending || (! receive->control_input && tunnelPressurePending(t, wire, upstream)))
    {
        if (! tunnelDecide(t,
                           wire,
                           upstream,
                           pending ? kTunnelDecisionInputDrained : kTunnelDecisionPressure,
                           true,
                           &receive->wake,
                           release,
                           lineGetState(wire, t)))
            tunnelFailLine(t, wire);
        return;
    }
    updatePressure(receive, t, wire, upstream);
}
