#pragma once

#include "MuxCommon/mux_wire.h"

/* Only paused-child queue admission should trade an ordinary allocation for a
 * smaller retained tier. Immediately forwarded frames keep their whole-chunk
 * fast path. Candidate sizes come from reusable small/medium/large tiers. */
static inline sbuf_t *muxPrepareQueuedPayload(buffer_pool_t *pool, sbuf_t *buf)
{
    if (sbufIsSplice(buf))
        return buf;
    const uint32_t    length  = sbufGetLength(buf);
    const uint16_t    padding = sbufGetInitialHeadroom(buf);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(pool, length, padding, &fit) || ! fit.pooled ||
        fit.allocation_charge >= sbufGetAllocationCharge(buf))
        return buf;

    sbuf_t *retained = bufferpoolGetBestFit(pool, fit.payload_capacity, fit.left_padding);
    assert(length <= sbufGetWritableCapacity(retained));
    memoryCopyLarge(sbufGetMutablePtr(retained), sbufGetRawPtr(buf), length);
    sbufSetLength(retained, length);
    bufferpoolReuseBuffer(pool, buf);
    return retained;
}

/* Ordinary paused-child candidates may compact to a cheaper pooled tier.
 * Valid splice sources retain their representation independently of other queues. */
static inline sbuf_t *muxPrepareRetainedCandidate(buffer_pool_t *pool, sbuf_t *buf, bool compact_ordinary)
{
    return compact_ordinary ? muxPrepareQueuedPayload(pool, buf) : buf;
}

/* Child accounting stays separate from incoming ownership. Overflow is pressure,
 * not a wrapped total. A zero configured limit disables only the finite bound. */
static inline bool muxTryParentReceiveCharge(size_t children, const splice_stream_t *stream, size_t *charge)
{
    const size_t incoming = splicestreamCharge(stream);
    if (children > SIZE_MAX - incoming)
        return false;
    *charge = children + incoming;
    return true;
}

static inline bool muxParentReceiveOverLimit(size_t children, const splice_stream_t *stream, size_t limit)
{
    size_t total;
    return ! muxTryParentReceiveCharge(children, stream, &total) || (limit != 0 && total >= limit);
}
