#pragma once

#include "buffer_queue.h"
#include "line.h"
#include "splice_buffer.h"

static inline bool tunnelStreamNeedsSplit(const sbuf_t *buf)
{
    const size_t prefix = sbufIsSplice(buf) ? sbufGetResidentPrefixLength(buf) : 0;
    return sbufGetLength(buf) - prefix > kTunnelPayloadHandoffBytes;
}

/* For an independent TCP producer after permission, feedback and previous
 * delivery have settled. The destination's direction is empty. Keep a
 * fitting buffer intact, including a splice prefix preceding a full body.
 * Otherwise take a padded prefix and retain the suffix in source. */
WW_MUST_USE static inline sbuf_t *tunnelTakeStreamPiece(line_t *line, bool upstream, sbuf_t **source)
{
    assert(! tunnelPayloadPending(line, upstream));
    sbuf_t      *buf    = *source;
    const size_t length = sbufGetLength(buf);
    if (! tunnelStreamNeedsSplit(buf) && tunnelPayloadFitsQueue(line, upstream, buf))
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
WW_MUST_USE static inline sbuf_t *tunnelPopStreamPiece(line_t *line, bool upstream, buffer_queue_t *queue)
{
    sbuf_t *buf   = bufferqueuePopFront(queue);
    sbuf_t *piece = tunnelTakeStreamPiece(line, upstream, &buf);
    if (buf != NULL)
        bufferqueuePushFront(queue, buf);
    return piece;
}
