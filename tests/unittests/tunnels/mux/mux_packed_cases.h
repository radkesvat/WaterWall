#pragma once

/* waterwall.muxcommon_wire_unit supplies the pool, pattern and real pipe helpers. */
#include "MuxCommon/credit/packed.h"

enum
{
    kPackedPadding = 33,
    kBlock         = kMuxPackedBlockBytes
};

static size_t testBlockCharge(void)
{
    size_t charge;
    require(muxPackedCharge(kBlock, kPackedPadding, &charge), "valid block geometry refused");
    require(charge == kBlock + 64 + sizeof(sbuf_t) + kSbufAllocationAlignment, "wrong aligned block charge");
    return charge;
}

static void checkPackedUsage(const buffer_queue_t *queue, const buffer_budget_t *budget, size_t bytes, size_t blocks)
{
    const size_t charge = blocks * testBlockCharge();
    require(bufferqueueGetLength(queue) == bytes && bufferqueueGetEntryCount(queue) == blocks &&
                bufferqueueGetCharge(queue) == charge,
            "packed queue lost payload or capacity");
    const buffer_budget_cost_t used = bufferbudgetGetUsage(budget);
    require(used.bytes == bytes && used.charge == charge, "aggregate and queue costs diverged");
}

static void testPackedFragments(buffer_pool_t *pool)
{
    buffer_queue_t  queue;
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {kBlock + 25, 2 * testBlockCharge()});
    bufferqueueInitEmpty(&queue);
    bufferqueueAttachBudget(&queue, &budget);
    sbuf_t      *source = bufferpoolGetLargeBuffer(pool);
    const size_t limit  = 2 * testBlockCharge() + 1;
    require(muxPackedAppend(&queue, source, 0, kPackedPadding, limit), "empty append failed");
    checkPackedUsage(&queue, &budget, 0, 0);

    for (size_t i = 0; i < kBlock + 26; ++i)
    {
        sbufReset(source);
        const uint8_t byte = (uint8_t) i;
        sbufAppendBytesInPlace(source, &byte, 1);
        if (i == 0 || i == kBlock)
        {
            const size_t exact = i == 0 ? testBlockCharge() : limit - 1;
            require(! bufferqueueTryAppendToBack(&queue, source, 1), "tail append bypassed missing space");
            require(! muxPackedAppend(&queue, source, 1, kPackedPadding, exact), "accepted exact child limit");
            require(sbufGetLength(source) == 1, "refusal consumed source");
            checkPackedUsage(&queue, &budget, i, i / kBlock);
        }
        if (i == kBlock + 25)
        {
            require(! muxPackedAppend(&queue, source, 1, kPackedPadding, limit), "tail append bypassed byte budget");
            require(sbufGetLength(source) == 1, "byte refusal consumed source");
            break;
        }
        require(muxPackedAppend(&queue, source, 1, kPackedPadding, limit), "one-byte fragment refused");
        require(sbufGetLength(source) == 0, "source prefix not consumed");
        checkPackedUsage(&queue, &budget, i + 1, 1 + i / kBlock);
    }

    require(muxPackedTake(&queue, kBlock + 26, kPackedPadding, pool) == NULL, "incomplete frame released");
    checkPackedUsage(&queue, &budget, kBlock + 25, 2);
    sbuf_t *head = muxPackedTake(&queue, kBlock - 1, kPackedPadding, pool);
    require(head != NULL, "partial head extraction failed");
    for (size_t i = 0; i < kBlock - 1; ++i)
        require(sbufGetRawPtr(head)[i] == (uint8_t) i, "fragment sequence corrupted");
    bufferpoolReuseBuffer(pool, head);
    checkPackedUsage(&queue, &budget, 26, 2);
    require(muxPackedAppend(&queue, source, 1, kPackedPadding, limit), "tail space lost after partial take");
    checkPackedUsage(&queue, &budget, 27, 2);
    head = muxPackedTake(&queue, 27, kPackedPadding, pool);
    require(head != NULL && sbufGetHeadroom(head) >= kPackedPadding, "cross-block extraction lost padding");
    for (size_t i = 0; i < 27; ++i)
        require(sbufGetRawPtr(head)[i] == (uint8_t) (i + kBlock - 1), "cross-block order changed");
    bufferpoolReuseBuffer(pool, head);
    bufferpoolReuseBuffer(pool, source);
    checkPackedUsage(&queue, &budget, 0, 0);
    bufferqueueDestroy(&queue);
}

static void testPackedFirstFrame(buffer_pool_t *pool)
{
    const uint32_t first = kMuxMaxDataFrameLength - 7;
    const uint32_t total = first + 19;
    buffer_queue_t queue;
    bufferqueueInitEmpty(&queue);
    sbuf_t *source = makePayload(pool, total);
    require(! muxPackedAppend(&queue, source, 1, UINT16_MAX, SIZE_MAX), "impossible padding admitted");
    require(muxPackedAppend(&queue, source, first - 2, kPackedPadding, SIZE_MAX), "first prefix refused");
    require(muxPackedTake(&queue, first, kPackedPadding, pool) == NULL, "partial first frame escaped");
    require(muxPackedAppend(&queue, source, 21, kPackedPadding, SIZE_MAX), "coalesced suffix refused");
    require(muxPackedTake(&queue, total, kPackedPadding, pool) == NULL, "oversize take exceeded scratch bound");
    size_t  scratch;
    sbuf_t *result = muxPackedTake(&queue, first, kPackedPadding, pool);
    require(result != NULL && sbufGetLength(result) == first && sbufGetHeadroom(result) >= kPackedPadding &&
                muxPackedCharge(first, kPackedPadding, &scratch) && sbufGetQueueCharge(result) == scratch,
            "whole first frame has unexpected scratch cost");
    for (uint32_t i = 0; i < first; ++i)
        require(sbufGetRawPtr(result)[i] == patternByte(i), "first frame did not survive reassembly");
    bufferpoolReuseBuffer(pool, result);
    result = muxPackedTake(&queue, 19, kPackedPadding, pool);
    require(result != NULL, "missing later frame");
    for (uint32_t i = 0; i < 19; ++i)
        require(sbufGetRawPtr(result)[i] == patternByte(first + i), "later frame corrupted");
    bufferpoolReuseBuffer(pool, result);
    bufferpoolReuseBuffer(pool, source);

    /* A dedicated first frame can have the same backing size as a packed block. */
    sbuf_t *dedicated = sbufCreateWithPadding(kBlock - 7, kPackedPadding);
    memoryZero(sbufAppendSpaceInPlace(dedicated, kBlock - 7), kBlock - 7);
    bufferqueuePushBack(&queue, dedicated);
    source = makePayload(pool, 3);
    require(muxPackedAppendAfterFirst(&queue, source, 2, kPackedPadding, SIZE_MAX) &&
                muxPackedAppendAfterFirst(&queue, source, 1, kPackedPadding, SIZE_MAX) &&
                bufferqueueGetEntryCount(&queue) == 2,
            "subsequent payloads did not pack behind first entry");
    result = bufferqueuePopFront(&queue);
    require(sbufGetLength(result) == kBlock - 7, "first frame absorbed the next payload");
    bufferpoolReuseBuffer(pool, result);
    result = muxPackedTake(&queue, 3, kPackedPadding, pool);
    require(result != NULL && sbufGetRawPtr(result)[2] == patternByte(2), "trailing bytes misplaced");
    bufferpoolReuseBuffer(pool, result);
    bufferpoolReuseBuffer(pool, source);
    bufferqueueDestroy(&queue);
}

static void testPackedSparseQueues(buffer_pool_t *pool)
{
    enum
    {
        kSlots = 2000
    };
    buffer_queue_t *queues = memoryAllocate(kSlots * sizeof(*queues));
    buffer_budget_t parent;
    const size_t    cap = kSlots * testBlockCharge();
    bufferbudgetInit(&parent, (buffer_budget_cost_t) {SIZE_MAX, cap});
    sbuf_t *source = bufferpoolGetLargeBuffer(pool);
    for (size_t i = 0; i < kSlots; ++i)
    {
        bufferqueueInitEmpty(&queues[i]);
        bufferqueueAttachBudget(&queues[i], &parent);
        require(bufferqueueGetCharge(&queues[i]) == 0, "idle slot allocated payload storage");
        const uint8_t byte = (uint8_t) i;
        sbufAppendBytesInPlace(source, &byte, 1);
        require(muxPackedAppend(&queues[i], source, 1, kPackedPadding, SIZE_MAX), "sparse child refused");
    }
    sbufReset(source);
    memoryZero(sbufAppendSpaceInPlace(source, kBlock), kBlock);
    require(! muxPackedAppend(&queues[0], source, kBlock, kPackedPadding, SIZE_MAX) &&
                sbufGetLength(source) == kBlock && bufferbudgetGetUsage(&parent).bytes == kSlots &&
                bufferbudgetGetUsage(&parent).charge == cap,
            "failed multi-block admission changed tail or aggregate");
    bufferpoolReuseBuffer(pool, source);
    for (size_t i = 0; i < kSlots; ++i)
    {
        sbuf_t *result = muxPackedTake(&queues[i], 1, kPackedPadding, pool);
        require(result != NULL && sbufReadUI8(result) == (uint8_t) i && sbufGetQueueCharge(result) == testBlockCharge(),
                "sparse child storage mismatch");
        bufferpoolReuseBuffer(pool, result);
        bufferqueueDestroy(&queues[i]);
    }
    require(bufferbudgetGetUsage(&parent).bytes == 0 && bufferbudgetGetUsage(&parent).charge == 0,
            "sparse queue teardown leaked budget");
    memoryFree(queues);
}

#if WW_HAVE_SPLICE
static void testPackedSplice(buffer_pool_t *pool)
{
    buffer_queue_t queue;
    bufferqueueInitEmpty(&queue);
    sbuf_t *start = makePayload(pool, kBlock - 5);
    bufferqueuePushBack(&queue, makeSplicePattern(pool, 5));
    require(bufferqueueBackTailroom(&queue) == 0 && ! bufferqueueTryAppendToBack(&queue, start, 1) &&
                sbufGetLength(start) == kBlock - 5,
            "splice tail accepted an in-place append");
    bufferpoolReuseBuffer(pool, bufferqueuePopFront(&queue));
    require(muxPackedAppend(&queue, start, kBlock - 5, kPackedPadding, SIZE_MAX), "preload refused");
    bufferpoolReuseBuffer(pool, start);
    sbuf_t *input = makeSplicePattern(pool, 8);
    memoryCopy(sbufShiftLeft(input, 3), "abc", 3);
    require(! muxPackedAppend(&queue, input, 11, kPackedPadding, 2 * testBlockCharge()) && sbufGetLength(input) == 11 &&
                sbufGetResidentPrefixLength(input) == 3,
            "refused range consumed a splice prefix");
    require(muxPackedAppend(&queue, input, 11, kPackedPadding, SIZE_MAX) && sbufGetLength(input) == 0,
            "splice range consumption failed");
    bufferpoolReuseBuffer(pool, input);
    sbuf_t *out = muxPackedTake(&queue, kBlock + 6, kPackedPadding, pool);
    require(out != NULL && ! sbufIsSplice(out) && memcmp(sbufGetRawPtr(out) + kBlock - 5, "abc", 3) == 0,
            "splice prefix misplaced");
    for (uint32_t i = 0; i < 8; ++i)
        require(sbufGetRawPtr(out)[kBlock - 2 + i] == patternByte(i), "private pipe body misplaced");
    bufferpoolReuseBuffer(pool, out);
    bufferqueueDestroy(&queue);
}
#endif
