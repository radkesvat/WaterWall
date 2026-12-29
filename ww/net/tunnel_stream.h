#pragma once

#include "buffer_queue.h"
#include "line.h"
#include "splice_buffer.h"

/* A whole cursor item must fit both the handoff and its backing storage limit.
 * The caller decides how to handle empty arrivals and protocol framing. */
static inline bool tunnelStreamItemFits(const input_t *input)
{
    return inputLength(input) <= kTunnelPayloadHandoffBytes && inputCharge(input) <= 2U * kTunnelPayloadHandoffBytes;
}

static inline bool tunnelStreamNeedsSplit(const sbuf_t *buf)
{
    const size_t prefix = sbufIsSplice(buf) ? sbufGetResidentPrefixLength(buf) : 0;
    return sbufGetLength(buf) - prefix > kTunnelPayloadHandoffBytes;
}

/* Bound the producer's handoff independently of current queue occupancy.
 * Preserve a fitting splice prefix and body. Compact a small payload on
 * oversized storage so it cannot consume a large share of a queue by itself.
 * Only submission decides whether the destination can admit this piece. */
WW_MUST_USE static inline sbuf_t *tunnelTakeStreamPiece(line_t *line, sbuf_t **source)
{
    sbuf_t      *buf    = *source;
    const size_t length = sbufGetLength(buf);
    if (! tunnelStreamNeedsSplit(buf) && sbufGetQueueCharge(buf) <= 2U * kTunnelPayloadHandoffBytes)
    {
        *source = NULL;
        return buf;
    }

    buffer_pool_t *pool  = lineGetBufferPool(line);
    const size_t   take  = min(length, (size_t) kTunnelPayloadHandoffBytes);
    sbuf_t        *piece = sbufMoveRangeTo(pool, buf, NULL, take, take, bufferpoolGetLargeBufferPadding(pool));
    if (take == length)
    {
        // Even a small body can occupy an allocation too large to queue.
        bufferpoolReuseBuffer(pool, buf);
        *source = NULL;
    }
    return piece;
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
