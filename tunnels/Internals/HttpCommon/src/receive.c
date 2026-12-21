#include "HttpCommon/receive.h"
#include "tunnel_admission.h"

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
                                       bool upstream, bool more, unsigned slices, void (*resume)(void *))
{
    if (target == NULL || target == wire)
        return kHttpReceiveReady;
    /* Finish one bounded input batch even under Pause. It can contain the
     * control frame which lets the opposite direction make progress. */
    const unsigned quantum = kTunnelPayloadHandoffBytes / kHttpReceiveSliceBytes;
    if (! receive->held && ! tunnelPayloadShouldYield(target, upstream) &&
        (! more || (slices < quantum && lineRunnableEventCount(target) < quantum)))
        return kHttpReceiveReady;
    if ((! more || (! receive->paused && slices < quantum)) && ! tunnelDeliveryPending(target, upstream))
        return kHttpReceiveReady;

    if (! receive->held)
    {
        /* Retain at most one bounded wire allocation across turns. Split
         * prefixes already have a separate waiting allowance. */
        if (! receive->paired_prefix && receive->active != NULL && sbufGetQueueCharge(receive->active) > (8U << 20))
            return kHttpReceiveRejected;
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
