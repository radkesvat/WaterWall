#include "MuxCommon/reactive/encode.h"

#include "MuxCommon/mux_limits.h"

bool muxTryComputeEncodedLength(uint32_t payload_length, bool prepend_open, uint32_t *encoded_length)
{
    assert(encoded_length != NULL);

    uint64_t data_frames =
        ((uint64_t) payload_length + (uint64_t) kMuxMaxDataFrameLength - 1U) / (uint64_t) kMuxMaxDataFrameLength;
    if (data_frames == 0)
    {
        data_frames = 1;
    }

    const uint64_t header_count = data_frames + (prepend_open ? UINT64_C(1) : UINT64_C(0));
    const uint64_t total_length = (uint64_t) payload_length + (header_count * (uint64_t) kMuxFrameLength);
    if (UNLIKELY(total_length > UINT32_MAX))
    {
        return false;
    }

    *encoded_length = (uint32_t) total_length;
    return true;
}

/* Allow a pipe only when every remaining entry can still use ordinary
 * fallback. A pipe's charge follows its completed logical geometry. */
static sbuf_t *batchPipe(buffer_pool_t *pool, uint16_t padding, size_t count, size_t allowance)
{
    sbuf_t *candidate = bufferpoolGetSpliceBuffer(pool);
    if (! candidate)
        return NULL;
    size_t cost;
    if (sbufSpliceMetadata(candidate).pipe_capacity >= count && sbufGetHeadroom(candidate) >= padding &&
        sbufTryComputeQueueCharge(sbufGetInitialHeadroom(candidate) + count, &cost) && cost <= allowance)
        return candidate;
    bufferpoolReuseBuffer(pool, candidate);
    return NULL;
}

mux_encode_result_t muxEncodeBatch(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open,
                                   mux_parent_output_t *output, size_t limit)
{
    const uint32_t length = sbufGetLength(input);
    assert(length > kMuxMaxDataFrameLength && output->pending.budget == NULL);
    uint32_t encoded_length;
    if (UNLIKELY(! muxTryComputeEncodedLength(length, prepend_open, &encoded_length)))
    {
        bufferpoolReuseBuffer(pool, input);
        return kMuxEncodeLengthOverflow;
    }

    /* Every frame except the optional short tail has the wire maximum.
     * Reserve slots and a worst-case ordinary fallback before consuming.
     * Each charge covers more than the logical length, so the byte and
     * charge totals are representable after this check. */
    const uint16_t    header  = prepend_open ? 2 * kMuxFrameLength : kMuxFrameLength;
    const uint16_t    padding = max(bufferpoolGetLargeBufferPadding(pool), header);
    const size_t      full    = length / kMuxMaxDataFrameLength;
    const size_t      tail    = length % kMuxMaxDataFrameLength;
    const size_t      used    = bufferqueueGetCharge(&output->pending);
    buffer_pool_fit_t large;
    buffer_pool_fit_t small = {0}; // Queried only when there is a tail.
    if (used > limit || encoded_length > limit - used ||
        ! bufferpoolQueryBestFit(pool, kMuxMaxDataFrameLength, padding, &large) ||
        (tail && ! bufferpoolQueryBestFit(pool, tail, padding, &small)))
        goto refused;
    const size_t last = tail ? small.allocation_charge : 0;
    if (last > limit - used || full > (limit - used - last) / large.allocation_charge ||
        ! bufferqueueReserveExtra(&output->pending, full + (tail != 0)))
        goto refused;

    size_t remaining = full * large.allocation_charge + last;
    while (sbufGetLength(input))
    {
        const size_t count = MIN_SIZE(sbufGetLength(input), kMuxMaxDataFrameLength);
        remaining -= count == kMuxMaxDataFrameLength ? large.allocation_charge : last;
        const size_t allowance = limit - bufferqueueGetCharge(&output->pending) - remaining;
        sbuf_t      *piece     = sbufIsSplice(input) ? batchPipe(pool, padding, count, allowance) : NULL;
        piece                  = sbufMoveRangeTo(pool, input, piece, count, count, padding);
        piece                  = muxEncodeDataFrame(pool, piece, cid, prepend_open);
        prepend_open           = false;
        assert(sbufGetQueueCharge(piece) <= allowance);
        discard bufferqueuePushBack(&output->pending, piece);
    }
    bufferpoolReuseBuffer(pool, input);
    return kMuxEncodeSuccess;

refused:
    bufferpoolReuseBuffer(pool, input);
    return kMuxEncodeLimit;
}
