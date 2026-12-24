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

static bool httpReceiveShouldDeferBody(const http_receive_t *receive, const line_t *target, bool upstream,
                                       const sbuf_t *body)
{
    /* A single slice can produce thousands of bodies. Count even inline
     * deliveries, which leave no backlog on the destination. */
    if (receive->bodies >= kHttpReceiveQuantum)
        return true;
    if (receiveTargetBusy(receive, target, upstream))
        return true;
    return ! tunnelPayloadFitsQueue(target, upstream, body);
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
    if (target == NULL)
        return kHttpWebSocketData;

    if (httpReceiveShouldDeferBody(receive, target, upstream, *out))
    {
        receive->websocket_body = *out;
        *out                    = NULL;
        return kHttpWebSocketYield;
    }
    ++receive->bodies;
    return kHttpWebSocketData;
}

/* The cursor continues on its own wake until the consumer asks for Pause.
 * Only then may the wire's Finish cancel what is still unread. */
static void holdWire(const http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    if (! receive->paused)
        tunnelPacePayload(t, wire, upstream, &receive->wake);
    else if (upstream)
        tunnelBlockUpstreamPayload(t, wire);
    else
        tunnelBlockDownstreamPayload(t, wire);
}

static void signalProducer(tunnel_t *t, line_t *wire, bool upstream, bool paused)
{
    if (upstream)
        tunnelPrevDownstreamPressure(t, wire, paused);
    else
        tunnelNextUpstreamPressure(t, wire, paused);
}

void httpReceivePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool paused,
                         TunnelFeedbackFn resume)
{
    receive->paused = paused;
    if (receive->held)
        holdWire(receive, t, wire, upstream);
    if (! receive->held)
        signalProducer(t, wire, upstream, paused);
    else if (! paused && ! tunnelFeedbackPending(&receive->wake))
    {
        /* On quiescence the wire destructor owns the cursor. */
        const bool armed = tunnelAfterFeedback(wire, &receive->wake, resume, lineGetState(wire, t));
        discard    armed;
    }
}

static bool receiveReady(const http_receive_t *receive, const line_t *target, bool upstream, unsigned slices, bool more)
{
    /* With no further handoff, the event count alone cannot start a hold.
     * An existing hold still waits for the last delivery, even under Pause. */
    if (! more)
        return receive->held ? ! tunnelDeliveryPending(target, upstream) : ! tunnelPayloadShouldYield(target, upstream);

    /* Retry a deferred body only at the start of a new pass. */
    if (slices >= kHttpReceiveQuantum || (slices != 0 && receive->websocket_body != NULL))
        return false;

    /* Finish one bounded input batch even under Pause. It can contain the
     * control frame which lets the opposite direction make progress. */
    if (receive->held && receive->paused)
        return false;
    return ! receiveTargetBusy(receive, target, upstream);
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
    if (target == NULL || target == wire)
        return kHttpReceiveReady;

    const bool more = httpReceiveHasInput(receive);
    if (receiveReady(receive, target, upstream, slices, more))
        return kHttpReceiveReady;
    if (! receiveCursorFits(receive))
        return kHttpReceiveRejected;

    if (! receive->held)
    {
        receive->held = true;
        holdWire(receive, t, wire, upstream);
        if (! receive->paused)
            signalProducer(t, wire, upstream, true);
    }
    if (more && receive->paused)
        return kHttpReceiveWaiting;
    if (! tunnelAfterLinkedPayload(wire, target, upstream, &receive->wake, resume, lineGetState(wire, t)))
        return kHttpReceiveRejected;
    return kHttpReceiveWaiting;
}

void httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream)
{
    receive->draining      = false;
    receive->paired_prefix = false;
    if (! receive->held)
        return;
    receive->held = false;
    if (upstream)
        tunnelUnblockUpstreamPayload(t, wire);
    else
        tunnelUnblockDownstreamPayload(t, wire);
    if (! receive->paused)
        signalProducer(t, wire, upstream, false);
}
