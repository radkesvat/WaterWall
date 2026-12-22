#include "HttpCommon/receive.h"
#include "tunnel_admission.h"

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

    /* A single slice can produce thousands of pooled bodies. Check the
     * actual buffer before transferring it. Resumed sends can run inline,
     * so also bound the pass independently of the destination backlog. */
    if (receive->bodies >= kHttpReceiveQuantum || lineRunnableEventCount(target) >= kHttpReceiveQuantum ||
        tunnelPayloadShouldYield(target, upstream) || (receive->held && tunnelDeliveryPending(target, upstream)) ||
        ! tunnelPayloadFitsQueue(target, upstream, *out))
    {
        receive->websocket_body = *out;
        *out                    = NULL;
        return kHttpWebSocketYield;
    }
    ++receive->bodies;
    return kHttpWebSocketData;
}

static void signalProducer(tunnel_t *t, line_t *wire, bool upstream, bool paused)
{
    if (upstream)
    {
        if (paused)
            tunnelPrevDownstreamPause(t, wire);
        else
            tunnelPrevDownstreamResume(t, wire);
    }
    else if (paused)
        tunnelNextUpstreamPause(t, wire);
    else
        tunnelNextUpstreamResume(t, wire);
}

void httpReceivePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool paused,
                         void (*resume)(void *))
{
    receive->paused = paused;
    if (! receive->held)
        signalProducer(t, wire, upstream, paused);
    else if (! paused && ! tunnelFeedbackPending(&receive->wake))
    {
        /* On quiescence the wire destructor owns the cursor. */
        const bool armed = tunnelAfterFeedback(wire, &receive->wake, resume, lineGetState(wire, t));
        discard    armed;
    }
}

http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, unsigned slices, void (*resume)(void *))
{
    if (slices == 0)
        receive->bodies = 0;
    if (target == NULL || target == wire)
        return kHttpReceiveReady;
    /* Finish one bounded input batch even under Pause. It can contain the
     * control frame which lets the opposite direction make progress. */
    const bool more         = receive->active != NULL || receive->websocket_body != NULL;
    const bool can_continue = slices < kHttpReceiveQuantum && (slices == 0 || receive->websocket_body == NULL);
    if (! receive->held && ! tunnelPayloadShouldYield(target, upstream) &&
        (! more || (can_continue && lineRunnableEventCount(target) < kHttpReceiveQuantum)))
        return kHttpReceiveReady;
    if ((! more || (! receive->paused && can_continue)) && ! tunnelDeliveryPending(target, upstream))
        return kHttpReceiveReady;

    /* The unread wire suffix and one unsubmitted body share the cursor
     * limit. An exact body read can retain the original wire allocation.
     * A previously unmatched split prefix has its own waiting allowance. */
    const size_t wire_charge =
        ! receive->paired_prefix && receive->active != NULL ? sbufGetQueueCharge(receive->active) : 0;
    if (wire_charge > kHttpReceiveCursorCharge ||
        (receive->websocket_body != NULL &&
         sbufGetQueueCharge(receive->websocket_body) > kHttpReceiveCursorCharge - wire_charge))
        return kHttpReceiveRejected;
    if (! receive->held)
    {
        receive->held = true;
        if (upstream)
            tunnelBlockUpstreamPayload(t, wire);
        else
            tunnelBlockDownstreamPayload(t, wire);
        if (! receive->paused)
            signalProducer(t, wire, upstream, true);
    }
    if ((! more || ! receive->paused) &&
        ! tunnelAfterLinkedPayload(wire, target, upstream, &receive->wake, resume, lineGetState(wire, t)))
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
