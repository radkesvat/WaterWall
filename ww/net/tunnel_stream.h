#pragma once

#include "buffer_queue.h"
#include "line.h"

/* Use the whole current item as a new body. Any existing header counts
 * as data for this encoder. The caller owns the empty-item policy. */
static inline bool tunnelStreamItemFits(const input_t *input)
{
    return inputLength(input) <= kTunnelPayloadHandoffBytes && inputCharge(input) <= kTunnelStreamHandoffCharge;
}

/* Only occupied original headroom is extra. This applies to ordinary
 * storage and splice wrappers, including after consuming a prefix. */
static inline size_t tunnelStreamPrefixBytes(const sbuf_t *buf)
{
    const size_t initial = sbufGetInitialHeadroom(buf);
    const size_t current = sbufGetHeadroom(buf);
    return current < initial ? initial - current : 0;
}

static inline bool tunnelStreamNeedsSplit(const sbuf_t *buf)
{
    return sbufGetLength(buf) > kTunnelPayloadHandoffBytes + tunnelStreamPrefixBytes(buf);
}

static inline bool tunnelStreamBufferFits(const sbuf_t *buf)
{
    return ! tunnelStreamNeedsSplit(buf) && sbufGetQueueCharge(buf) <= kTunnelStreamHandoffCharge;
}

/* Test an in-place prepend before taking a grant or changing the buffer.
 * Bytes put back into consumed body space count toward the data limit. */
static inline bool tunnelStreamCanFrame(const sbuf_t *buf, uint16_t header, uint16_t trailer)
{
    const size_t room = sbufGetHeadroom(buf);
    if (room < header || (trailer && (sbufIsSplice(buf) || sbufGetTailroom(buf) < trailer)) ||
        sbufGetQueueCharge(buf) > kTunnelStreamHandoffCharge)
        return false;
    const size_t initial   = sbufGetInitialHeadroom(buf);
    const size_t recovered = room > initial ? room - initial : 0;
    return sbufGetLength(buf) <= kTunnelPayloadHandoffBytes - MIN_SIZE(recovered, header) - trailer;
}

/* A custom pool can have an oversized tier, even for a short body. */
WW_MUST_USE sbuf_t *tunnelStreamBuffer(buffer_pool_t *pool, size_t body, uint16_t padding);

/* Preserve a fitting wrapper. A short splice prefix can need a new
 * private pipe. An oversized ordinary allocation needs a bounded copy. */
WW_MUST_USE sbuf_t *tunnelStreamEnsureHeadroom(buffer_pool_t *pool, sbuf_t *body, uint16_t header);

/* Take a nonempty range of delivered stream bytes with full onward
 * padding. The range can span arrivals. A failed take fails the line. */
WW_MUST_USE static inline sbuf_t *streamTakeHandoff(stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    assert(available);
    sbuf_t *piece = streamTakeBytes(stream, MIN_SIZE(available, kTunnelPayloadHandoffBytes));
    assert(! piece || tunnelStreamBufferFits(piece));
    return piece;
}

/* A first request may need an ordinary copy with full onward padding.
 * Count its inline header in that case. An ordinary range cut by WW
 * starts with fresh pool padding and can use it for the prepend. */
static inline size_t tunnelStreamBodyLimit(line_t *line, const sbuf_t *buf, uint16_t header)
{
    if (! header || sbufGetLength(buf) <= (size_t) kTunnelPayloadHandoffBytes - header)
        return kTunnelPayloadHandoffBytes;
    if (! sbufIsSplice(buf))
    {
        const bool copy =
            sbufGetLength(buf) > kTunnelPayloadHandoffBytes || sbufGetQueueCharge(buf) > kTunnelStreamHandoffCharge;
        if (copy ? bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)) >= header
                 : tunnelStreamCanFrame(buf, header, 0))
            return kTunnelPayloadHandoffBytes;
    }
    return kTunnelPayloadHandoffBytes - header;
}

/* Take at most the current item, preserving an empty item. Reserve room
 * for at most header bytes of ordinary framing, or pass zero for a body
 * without framing. The caller still checks headroom before prepending. */
WW_MUST_USE sbuf_t *streamTakeBody(input_t *input, uint16_t header);

/* Combine one opening header and body in ordinary storage. Pass a body
 * sized for this header or a whole, bounded datagram, or NULL for a header
 * alone. Consumes the source even on refusal. On success fill the
 * exposed bytes before sending. */
WW_MUST_USE sbuf_t *tunnelPrependStreamHeader(tunnel_t *t, line_t *line, sbuf_t *body, uint16_t header);

/* Bound the producer's handoff independently of current queue occupancy.
 * Preserve a fitting prefix and body. Compact a small payload on
 * oversized storage so it cannot consume a large share of a queue by itself.
 * Only submission decides whether the destination can admit this piece. */
WW_MUST_USE sbuf_t *tunnelTakeStreamPieceWithHeader(line_t *line, sbuf_t **source, uint16_t header);

WW_MUST_USE static inline sbuf_t *tunnelTakeStreamPiece(line_t *line, sbuf_t **source)
{
    return tunnelTakeStreamPieceWithHeader(line, source, 0);
}

/* Pop before changing length. Reinsertion uses the released slot and at
 * most the original charge. Neither operation invokes a callback. */
WW_MUST_USE static inline sbuf_t *tunnelPopStreamPiece(line_t *line, buffer_queue_t *queue)
{
    sbuf_t *buf   = bufferqueuePopFront(queue);
    sbuf_t *piece = tunnelTakeStreamPiece(line, &buf);
    if (buf != NULL)
        bufferqueuePushFront(queue, buf);
    return piece;
}
