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

mux_encode_result_t muxMeasureEncoding(const buffer_pool_t *pool, const sbuf_t *input, bool prepend_open,
                                       mux_encoding_t *encoding)
{
    const size_t   length = input ? sbufGetLength(input) : 0;
    const uint16_t header = prepend_open ? 2 * kMuxFrameLength : kMuxFrameLength;
    *encoding = (mux_encoding_t) {.slots = 1, .padding = max(bufferpoolGetLargeBufferPadding(pool), header)};
    if (length <= kMuxMaxDataFrameLength)
    {
        if (input && sbufGetHeadroom(input) >= header)
            encoding->charge = sbufGetQueueCharge(input);
        else
        {
            buffer_pool_fit_t fit;
            if (! bufferpoolQueryBestFit(pool, length, encoding->padding, &fit))
                return kMuxEncodeLimit;
            encoding->charge = fit.allocation_charge;
        }
        return kMuxEncodeSuccess;
    }

    uint32_t encoded_length;
    if (! muxTryComputeEncodedLength((uint32_t) length, prepend_open, &encoded_length))
        return kMuxEncodeLengthOverflow;

    /* Every frame except the optional short tail has the wire maximum.
     * Each charge includes sufficient padding for its header, so fitting
     * the storage sum also proves the full encoded length fits. */
    const size_t      full = length / kMuxMaxDataFrameLength;
    const size_t      tail = length % kMuxMaxDataFrameLength;
    buffer_pool_fit_t large;
    buffer_pool_fit_t small = {0}; // Queried only when there is a tail.
    if (! bufferpoolQueryBestFit(pool, kMuxMaxDataFrameLength, encoding->padding, &large) ||
        (tail && ! bufferpoolQueryBestFit(pool, tail, encoding->padding, &small)))
        return kMuxEncodeLimit;
    const size_t last = tail ? small.allocation_charge : 0;
    if (full > (SIZE_MAX - last) / large.allocation_charge)
        return kMuxEncodeLimit;
    encoding->full_charge = large.allocation_charge;
    encoding->charge      = full * encoding->full_charge + last;
    encoding->slots       = full + (tail != 0);
    assert(encoding->charge >= encoded_length);
    return kMuxEncodeSuccess;
}

sbuf_t *muxEncodeSingle(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open)
{
    const uint16_t header = prepend_open ? 2 * kMuxFrameLength : kMuxFrameLength;
    if (sbufIsSplice(input) && sbufGetHeadroom(input) < header)
    {
        mux_encoding_t            geometry;
        const mux_encode_result_t result = muxMeasureEncoding(pool, input, prepend_open, &geometry);
        assert(result == kMuxEncodeSuccess);
        discard      result;
        const size_t count = sbufGetLength(input);
        sbuf_t      *piece = count ? batchPipe(pool, geometry.padding, count, geometry.charge) : NULL;
        piece              = sbufMoveRangeTo(pool, input, piece, count, count, geometry.padding);
        bufferpoolReuseBuffer(pool, input);
        input = piece;
    }
    return muxEncodeDataFrame(pool, input, cid, prepend_open);
}

mux_encode_result_t muxEncodeBatch(buffer_pool_t *pool, sbuf_t *input, mux_cid_t cid, bool prepend_open,
                                   mux_parent_output_t *output, size_t limit)
{
    assert(sbufGetLength(input) > kMuxMaxDataFrameLength && output->pending.budget == NULL);
    mux_encoding_t            geometry;
    const mux_encode_result_t result = muxMeasureEncoding(pool, input, prepend_open, &geometry);
    const size_t              used   = bufferqueueGetCharge(&output->pending);
    if (result != kMuxEncodeSuccess || used > limit || geometry.charge > limit - used ||
        ! bufferqueueReserveExtra(&output->pending, geometry.slots))
    {
        bufferpoolReuseBuffer(pool, input);
        return result == kMuxEncodeSuccess ? kMuxEncodeLimit : result;
    }

    // A pipe can use savings on earlier pieces. Never borrow spare
    // capacity outside this delivery's prepared allocation.
    const size_t reserved  = used + geometry.charge;
    size_t       remaining = geometry.charge;
    while (sbufGetLength(input))
    {
        const size_t count = MIN_SIZE(sbufGetLength(input), kMuxMaxDataFrameLength);
        remaining -= count == kMuxMaxDataFrameLength ? geometry.full_charge : remaining;
        const size_t allowance = reserved - bufferqueueGetCharge(&output->pending) - remaining;
        sbuf_t      *piece     = sbufIsSplice(input) ? batchPipe(pool, geometry.padding, count, allowance) : NULL;
        piece                  = sbufMoveRangeTo(pool, input, piece, count, count, geometry.padding);
        piece                  = muxEncodeDataFrame(pool, piece, cid, prepend_open);
        prepend_open           = false;
        assert(sbufGetQueueCharge(piece) <= allowance);
        discard bufferqueuePushBack(&output->pending, piece);
    }
    bufferpoolReuseBuffer(pool, input);
    return kMuxEncodeSuccess;
}
