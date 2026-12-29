#pragma once

#include "line.h"
#include "objects/node.h"
#include "splice_buffer.h"
#include "tunnel_progress.h"

enum
{
    kUotHeaderSize    = 2,
    kUotFrameLimit    = kUotHeaderSize + UINT16_MAX,
    kUotFramesPerTurn = 64,
    // Preserve the smaller outbound limit after IPv4, UDP and framing headers.
    kMaxAllowedUDPPacketLength = UINT16_MAX - 20 - 8 - kUotHeaderSize
};

/* The datagram-facing caller has checked its whole-record size policy.
 * Empty records still need a real two-byte prefix. */
WW_MUST_USE static inline sbuf_t *udpovertcpEncode(tunnel_t *t, line_t *line, input_t *input)
{
    assert(inputLength(input) <= kMaxAllowedUDPPacketLength && t->node->required_padding_left >= kUotHeaderSize);
    discard        t;
    sbuf_t        *buf    = sbufEnsureHeadroom(lineGetBufferPool(line), inputTake(input), kUotHeaderSize);
    const uint16_t length = (uint16_t) sbufGetLength(buf);
    sbufShiftLeft(buf, kUotHeaderSize);
    sbufWriteUnAlignedUI16(buf, htons(length));
    return buf;
}

/* Only the stream-facing direction calls this decoder. Keep the two-byte
 * length at the cursor until the entire datagram can be taken. Return true
 * only when another complete frame needs a turn. */
static inline bool udpovertcpDecodeBatch(tunnel_t *t, line_t *line, input_t *input, bool upstream)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    size_t bytes = 0;
    for (unsigned frames = 0; streamAvailable(stream) >= kUotHeaderSize; ++frames)
    {
        const uint8_t *header = streamPeek(stream, kUotHeaderSize);
        if (! header)
            return false;
        const size_t size = kUotHeaderSize + ((size_t) header[0] << 8) + header[1];
        if (streamAvailable(stream) < size)
            break;

        // An entire batch can consist of empty datagrams.
        if (frames == kUotFramesPerTurn || bytes >= kTunnelPayloadHandoffBytes)
            return true;

        // Consume a gathered prefix once. A nonresident body stays in
        // its pipe when possible, and a zero length still emits one item.
        streamConsume(stream, kUotHeaderSize);
        const size_t   length   = size - kUotHeaderSize;
        buffer_pool_t *pool     = lineGetBufferPool(line);
        sbuf_t        *datagram = length ? streamTakeBytes(stream, length)
                                         : bufferpoolGetBestFit(pool, 0, bufferpoolGetLargeBufferPadding(pool));
        if (! datagram)
            return false;
        bytes += size;
        if (upstream)
            tunnelNextUpstreamPayload(t, line, datagram);
        else
            tunnelPrevDownstreamPayload(t, line, datagram);
        if (line->aborting)
            return false;
    }
    return false;
}

static inline input_result_t udpovertcpDecode(tunnel_t *t, line_t *line, input_t *input, bool upstream)
{
    if (! udpovertcpDecodeBatch(t, line, input, upstream))
        return kInputReady;
    tunnelYieldInput(t, line, upstream);
    return kInputBlocked;
}

/* At EOF any suffix after the last complete frame is truncated. */
static inline bool udpovertcpDrainBatch(tunnel_t *t, line_t *line, bool upstream)
{
    input_t *input = tunnelInput(t, line, upstream);
    if (udpovertcpDecodeBatch(t, line, input, upstream))
        return true;
    if (! line->aborting && streamAvailable(inputStream(input)))
        tunnelFailLine(t, line);
    return false;
}

static inline void udpovertcpFinish(tunnel_t *t, line_t *line, bool upstream)
{
    if (! udpovertcpDrainBatch(t, line, upstream))
        return;
    tunnelDeferFinish(t, line);
    if (! tunnelRequestTurn(t, line, upstream, true))
        tunnelFailLine(t, line);
}

static inline void udpovertcpContinueFinish(tunnel_t *t, line_t *line)
{
    const bool upstream = tunnelNotified(t, line, true, kNotifyTurn);
    assert(upstream || tunnelNotified(t, line, false, kNotifyTurn));
    if (udpovertcpDrainBatch(t, line, upstream))
    {
        if (! tunnelRequestTurn(t, line, upstream, true))
            tunnelFailLine(t, line);
    }
    else if (! line->aborting)
        tunnelCompleteFinish(t, line);
}
