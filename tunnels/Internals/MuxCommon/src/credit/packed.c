#include "MuxCommon/credit/packed.h"

#include "MuxCommon/mux_wire.h"

bool muxPackedCharge(size_t bytes, uint16_t padding, size_t *charge)
{
    size_t capacity;
    return sbufTryComputeCapacity(bytes, padding, &capacity) && sbufTryComputeQueueCharge(capacity, charge);
}

static bool appendPacked(buffer_queue_t *queue, sbuf_t *source, size_t bytes, uint16_t padding, size_t exclusive_limit,
                         bool keep_first)
{
    if (bytes == 0)
        return true;
    const size_t current = bufferqueueGetCharge(queue);
    if (bytes > sbufGetLength(source) || current >= exclusive_limit || bytes > SIZE_MAX - bufferqueueGetLength(queue))
        return false;

    /* Check the whole suffix before consuming even its first pipe byte.
     * Only the head and tail may be partial, including after a short take. */
    const size_t fill =
        keep_first && bufferqueueGetEntryCount(queue) == 1 ? 0 : min(bytes, bufferqueueBackTailroom(queue));
    if (bytes == fill)
        return bufferqueueTryAppendToBack(queue, source, fill);
    const size_t blocks = 1 + (bytes - fill - 1) / kMuxPackedBlockBytes;
    size_t       block_charge;
    if (! muxPackedCharge(kMuxPackedBlockBytes, padding, &block_charge) ||
        blocks > (exclusive_limit - current - 1) / block_charge)
        return false;
    if (queue->budget != NULL)
    {
        const buffer_budget_cost_t used   = bufferbudgetGetUsage(queue->budget);
        const buffer_budget_cost_t limits = bufferbudgetGetLimits(queue->budget);
        if (bytes > limits.bytes - used.bytes || blocks * block_charge > limits.charge - used.charge)
            return false;
    }
    if (! bufferqueueReserveExtra(queue, blocks) || ! bufferqueueTryAppendToBack(queue, source, fill))
        return false;

    /* No callbacks or competing admissions between preflight and insertion. */
    bytes -= fill;
    while (bytes != 0)
    {
        const size_t count = min(bytes, (size_t) kMuxPackedBlockBytes);
        sbuf_t      *block = sbufCreateWithPadding(kMuxPackedBlockBytes, padding);
        assert(sbufGetQueueCharge(block) == block_charge);
        if (sbufIsSplice(source))
            sbufSpliceReadToBuffer(source, block, count);
        else
            sbufMoveTo(block, source, count);
        bufferqueuePushBack(queue, block);
        bytes -= count;
    }
    return true;
}

bool muxPackedAppend(buffer_queue_t *queue, sbuf_t *source, size_t bytes, uint16_t padding, size_t exclusive_limit)
{
    return appendPacked(queue, source, bytes, padding, exclusive_limit, false);
}

bool muxPackedAppendAfterFirst(buffer_queue_t *queue, sbuf_t *source, size_t bytes, uint16_t padding,
                               size_t exclusive_limit)
{
    assert(bufferqueueGetEntryCount(queue) != 0);
    return appendPacked(queue, source, bytes, padding, exclusive_limit, true);
}

sbuf_t *muxPackedTake(buffer_queue_t *queue, size_t bytes, uint16_t padding, buffer_pool_t *pool)
{
    size_t charge;
    if (bytes == 0 || bytes > kMuxMaxDataFrameLength || bytes > bufferqueueGetLength(queue) ||
        ! muxPackedCharge(bytes, padding, &charge))
        return NULL;

    const sbuf_t *head = bufferqueueFront(queue);
    if (sbufGetLength(head) == bytes && sbufGetHeadroom(head) >= padding)
        return bufferqueuePopFront(queue);

    sbuf_t *result = sbufCreateWithPadding(bytes, padding);
    assert(sbufGetQueueCharge(result) == charge);
    while (bytes != 0)
    {
        const sbuf_t *block = bufferqueueFront(queue);
        const size_t count = min(bytes, sbufGetLength(block));
        sbufAppendBytesInPlace(result, sbufGetRawPtr(block), count);
        bytes -= count;
        if (count == sbufGetLength(block))
            bufferpoolReuseBuffer(pool, bufferqueuePopFront(queue));
        else
            bufferqueueConsumeFrontPrefix(queue, count);
    }
    return result;
}
