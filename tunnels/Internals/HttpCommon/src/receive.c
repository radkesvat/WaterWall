#include "HttpCommon/receive.h"
#include "HttpCommon/buffers.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

enum
{
    kHttpReceiveQuantum = kTunnelPayloadHandoffBytes / kHttpReceiveSliceBytes,
    /* The only carry across nghttp2 feeds is an incomplete header or
     * control frame. A partial data body is always consumed or yielded. */
    kHttpWebSocketBatch = kHttpReceiveSliceBytes + 125
};

void httpReceiveWebSocketClear(http_receive_t *receive, buffer_pool_t *pool)
{
    if (receive->decoded != NULL)
    {
        bufferpoolReuseBuffer(pool, receive->decoded);
        receive->decoded = NULL;
    }
    receive->websocket_blocked = false;
}

void httpReceiveDestroy(http_receive_t *receive, buffer_pool_t *pool)
{
    httpReceiveUnlink(receive);
    bufferqueueDestroy(&receive->h2_chunks);
    httpReceiveWebSocketClear(receive, pool);
}

bool httpReceiveWebSocketPush(http_receive_t *receive, buffer_pool_t *pool, const uint8_t *data, size_t length)
{
    sbuf_t      *buf  = receive->decoded;
    const size_t used = buf ? sbufGetLength(buf) : 0;
    if (length > kHttpWebSocketBatch - used)
        return false;
    if (! buf)
        receive->decoded = httpDataBuffer(pool, length);
    else if (sbufGetTailroom(buf) < length)
    {
        receive->decoded = sbufCreateWithPadding(kHttpWebSocketBatch, bufferpoolGetLargeBufferPadding(pool));
        sbufAppendBytesInPlace(receive->decoded, sbufGetRawPtr(buf), used);
        bufferpoolReuseBuffer(pool, buf);
    }
    sbufAppendBytesInPlace(receive->decoded, data, length);
    return true;
}

/* nghttp2 lends DATA until callback return. Preserve each ordinary chunk
 * for handoff after the feed, when the wire cursor has advanced. */
int httpReceiveHttp2Data(http_receive_t *receive, bool websocket, const uint8_t *data, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(receive->wire);
    if (websocket)
        return httpReceiveWebSocketPush(receive, pool, data, length) ? 0 : NGHTTP2_ERR_CALLBACK_FAILURE;

    sbuf_t *buf = httpDataBuffer(pool, length);
    sbufAppendBytesInPlace(buf, data, length);
    if (bufferqueueTryPushBack(&receive->h2_chunks, &buf))
        return 0;
    bufferpoolReuseBuffer(pool, buf);
    return NGHTTP2_ERR_CALLBACK_FAILURE;
}

/* nghttp2 owns frame validation. Track only the wire boundary for EOF,
 * including a short three-byte length or the rest of the nine-byte
 * frame header. The server begins with the fixed client preface. */
static void trackHttp2Boundary(http_receive_t *receive, const uint8_t *bytes, size_t length)
{
    while (length)
    {
        if (receive->h2_length_bytes != 3)
        {
            receive->h2_remaining = (receive->h2_remaining << 8) | *bytes++;
            --length;
            if (++receive->h2_length_bytes == 3)
                receive->h2_remaining += 6;
            continue;
        }
        const size_t take = min(length, (size_t) receive->h2_remaining);
        bytes += take;
        length -= take;
        receive->h2_remaining -= (uint32_t) take;
        if (! receive->h2_remaining)
            receive->h2_length_bytes = 0;
    }
}

bool httpReceiveHttp2(http_receive_t *receive, stream_input_t *wire, nghttp2_session *session)
{
    const size_t   length = min(streamAvailable(wire), (size_t) kHttpReceiveSliceBytes);
    const uint8_t *bytes  = streamPeek(wire, length);
    if (! bytes)
        return false;
    const nghttp2_ssize used = nghttp2_session_mem_recv2(session, bytes, length);
    if (used <= 0 || (size_t) used > length)
    {
        LOGE("HTTP: nghttp2_session_mem_recv2 consumed %zd of %zu bytes", used, length);
        return false;
    }
    trackHttp2Boundary(receive, bytes, (size_t) used);
    streamConsume(wire, (size_t) used);
    return true;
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
                                                 stream_input_t *wire, line_t *target, bool upstream, sbuf_t **out)
{
    const bool ready =
        ! target || ! receive->separate || receive->control_input || ! receiveTargetBusy(receive, target, upstream);
    const http_websocket_input_t input =
        wire ? (http_websocket_input_t) {.wire = wire}
             : (http_websocket_input_t) {.decoded = &receive->decoded, .pool = lineGetBufferPool(receive->wire)};
    const http_websocket_result_t result =
        httpWebSocketDecoderStep(decoder, input, upstream, ready, &receive->websocket_steps_left, out);
    receive->websocket_blocked = result == kHttpWebSocketYield;
    return result;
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
    tunnelDiscardInput(t, wire, upstream);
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

http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, unsigned slices)
{
    if (slices == 0)
        receive->websocket_steps_left = kHttpReceiveQuantum;
    receive->separate = target != NULL && target != wire;

    const bool more       = httpReceiveCanResume(receive);
    const bool limit      = more && (slices >= kHttpReceiveQuantum || (slices != 0 && receive->websocket_blocked));
    const bool needs_body = target != NULL && ! receive->control_input;
    const bool paused     = needs_body && more && (receive->held || limit) && tunnelConsumerPaused(t, target, upstream);
    /* A shared-line direction includes this reader's later input. Only
     * the immediate consumer can hold this reader's handoffs. */
    const bool busy = needs_body && (receive->separate ? receiveTargetBusy(receive, target, upstream)
                                                       : tunnelNeighborPayloadBlocked(t, wire, upstream));
    if (! limit && ! paused && ! busy)
        return kHttpReceiveReady;

    /* The protocol gate can also wait for a handoff after the last
     * byte. Only a runnable suffix belongs in producer watermarks. */
    tunnelSetInputDrainable(t, wire, upstream, more);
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
    if (receive->held)
    {
        receive->held = false;
        tunnelSetInputDrainable(t, wire, upstream, false);
        updateReader(receive, t, wire, upstream);
    }
}
