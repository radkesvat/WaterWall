/* Ordinary buffers use three worker-local caches. Splice entries
 * belong to a separate bounded inventory of private pipes. */
#include "buffer_pool.h"
#include "buffer_pool_internal.h"
#include "loggers/internal_logger.h"
#include "shiftbuffer.h"
#include "splice_buffer.h"
#include "wmath.h"

enum
{
    kBufferPoolRechargeBatchSize = 4,
    kSpliceBufferLocalCacheLimit = 8
};

/* Best-fit ties follow this order. A custom pool may supply its sizes
 * in any order and require different padding for each tier. */
enum
{
    kBufferPoolTierSmall,
    kBufferPoolTierMedium,
    kBufferPoolTierLarge,
    kOrdinaryTierCount
};

/* Recycling and pooled duplication prefer the larger named tier in a tie. */
static const unsigned tierPreference[] = {kBufferPoolTierLarge, kBufferPoolTierMedium, kBufferPoolTierSmall};

typedef struct
{
    master_pool_t       *master;
    master_pool_item_t **buffers;
    uint32_t             count;
    uint32_t             payload_size;
    uint16_t             padding;
} ordinary_tier_t;

struct buffer_pool_s
{
    ordinary_tier_t tiers[kOrdinaryTierCount];
    uint32_t        width;
    uint32_t        free_threshold;
    uint32_t        splice_payload_limit;
    uint32_t        waiting_budget_basis;
    uint16_t        splice_buffer_left_padding;
    uint32_t        splice_count;
    sbuf_t         *splice_buffers[kSpliceBufferLocalCacheLimit];
#if POOL_THREAD_CHECK
    tid_t tid;
#endif
};

#if POOL_THREAD_CHECK
static inline void bufferpoolDebugCheckThreadAccess(buffer_pool_t *pool)
{
    if (UNLIKELY(pool->tid == 0))
    {
        // This is the first access, set the thread ID
        pool->tid = getTID();
    }
    if (UNLIKELY(pool->tid != getTID()))
    {
        printError("BufferPool: Access from wrong thread %d, expected %d", getTID(), pool->tid);
        abortProgramNow(1);
    }
}
#else
#define bufferpoolDebugCheckThreadAccess(pool) ((void) (pool))
#endif

uint32_t bufferpoolGetLargeBufferSize(const buffer_pool_t *pool)
{
    return pool->tiers[kBufferPoolTierLarge].payload_size;
}

uint32_t bufferpoolGetSplicePayloadLimit(const buffer_pool_t *pool)
{
    return pool->splice_payload_limit;
}

uint32_t bufferpoolGetWaitingBudgetBasis(const buffer_pool_t *pool)
{
    return pool->waiting_budget_basis;
}

uint16_t bufferpoolGetLargeBufferPadding(const buffer_pool_t *pool)
{
    return pool->tiers[kBufferPoolTierLarge].padding;
}

uint32_t bufferpoolGetMediumBufferSize(const buffer_pool_t *pool)
{
    return pool->tiers[kBufferPoolTierMedium].payload_size;
}

uint16_t bufferpoolGetMediumBufferPadding(const buffer_pool_t *pool)
{
    return pool->tiers[kBufferPoolTierMedium].padding;
}

uint32_t bufferpoolGetSmallBufferSize(const buffer_pool_t *pool)
{
    return pool->tiers[kBufferPoolTierSmall].payload_size;
}

uint16_t bufferpoolGetSmallBufferPadding(const buffer_pool_t *pool)
{
    return pool->tiers[kBufferPoolTierSmall].padding;
}

uint32_t bufferpoolGetSpliceBufferStorageSize(const buffer_pool_t *pool)
{
    discard pool;
    return SPLICE_BUFFER_STORAGE_SIZE;
}

uint16_t bufferpoolGetSpliceBufferPadding(const buffer_pool_t *pool)
{
    return pool->splice_buffer_left_padding;
}

static master_pool_item_t *createOrdinaryBuffer(void *userdata)
{
    const ordinary_tier_t *tier = userdata;
    return sbufCreateWithPadding(tier->payload_size, tier->padding);
}

static void destroyOrdinaryBuffer(master_pool_item_t *item)
{
    sbufDestroy(item);
}

#if BYPASS_BUFFERPOOL != 1
static bool bufferMatchesTier(const sbuf_t *buf, const ordinary_tier_t *tier)
{
    return sbufGetTotalCapacityNoPadding(buf) == tier->payload_size && sbufGetInitialHeadroom(buf) == tier->padding;
}

static void refillOrdinaryTier(buffer_pool_t *pool, ordinary_tier_t *tier)
{
    assert(tier->count == 0);
    const uint32_t count = min(pool->width, (uint32_t) kBufferPoolRechargeBatchSize);
    masterpoolGetItems(tier->master, tier->buffers, count, tier);
    for (uint32_t i = 0; i < count; ++i)
    {
        // A shared master can contain buffers returned by pools with different geometry.
        if (UNLIKELY(! bufferMatchesTier(tier->buffers[i], tier)))
        {
            sbufDestroy(tier->buffers[i]);
            tier->buffers[i] = createOrdinaryBuffer(tier);
        }
    }
    tier->count = count;
#if BUFFER_POOL_DEBUG == 1
    LOGD("BufferPool: added %u buffers to local cache (payload=%u padding=%u)",
         count,
         tier->payload_size,
         (unsigned) tier->padding);
#endif
}

static void cacheOrdinaryBuffer(buffer_pool_t *pool, ordinary_tier_t *tier, sbuf_t *buf)
{
    if (UNLIKELY(tier->count > pool->free_threshold))
    {
        // The threshold is at least one width, so a full batch is always available.
        tier->count -= pool->width;
        masterpoolReuseItems(tier->master, tier->buffers + tier->count, pool->width);
#if BUFFER_POOL_DEBUG == 1
        LOGD("BufferPool: returned %u buffers to master (payload=%u padding=%u cached=%u)",
             pool->width,
             tier->payload_size,
             (unsigned) tier->padding,
             tier->count);
#endif
    }
    assert(tier->count < 2U * pool->width);
    tier->buffers[tier->count++] = buf;
}

static void refillSpliceBuffers(buffer_pool_t *pool)
{
    assert(pool->splice_count == 0);
    pool->splice_count =
        sbufSplicePoolGetBuffers(pool->splice_buffers, kBufferPoolRechargeBatchSize, pool->splice_buffer_left_padding);
}

static void shrinkSpliceBuffers(buffer_pool_t *pool)
{
    const uint32_t count = min(pool->splice_count, (uint32_t) kBufferPoolRechargeBatchSize);
    for (uint32_t i = 0; i < count; ++i)
        sbufDestroySplice(pool->splice_buffers[--pool->splice_count]);
}

#endif

static inline sbuf_t *checkoutOrdinary(buffer_pool_t *pool, unsigned index)
{
    ordinary_tier_t *tier = &pool->tiers[index];
#if BYPASS_BUFFERPOOL == 1
    return createOrdinaryBuffer(tier);
#else
    bufferpoolDebugCheckThreadAccess(pool);
    if (LIKELY(tier->count))
        return tier->buffers[--tier->count];

    // On a miss, borrow only from caches with identical capacity and padding.
    static const unsigned fallback[] = {kBufferPoolTierLarge, kBufferPoolTierSmall, kBufferPoolTierMedium};
    for (size_t i = 0; i < ARRAY_SIZE(fallback); ++i)
    {
        ordinary_tier_t *other = &pool->tiers[fallback[i]];
        if (other->count && other->payload_size == tier->payload_size && other->padding == tier->padding)
            return other->buffers[--other->count];
    }
    refillOrdinaryTier(pool, tier);
    return tier->buffers[--tier->count];
#endif
}

sbuf_t *bufferpoolGetLargeBuffer(buffer_pool_t *pool)
{
    return checkoutOrdinary(pool, kBufferPoolTierLarge);
}

sbuf_t *bufferpoolGetMediumBuffer(buffer_pool_t *pool)
{
    return checkoutOrdinary(pool, kBufferPoolTierMedium);
}

sbuf_t *bufferpoolGetSmallBuffer(buffer_pool_t *pool)
{
    return checkoutOrdinary(pool, kBufferPoolTierSmall);
}

sbuf_t *bufferpoolGetSpliceBuffer(buffer_pool_t *pool)
{
    bufferpoolDebugCheckThreadAccess(pool);
    sbufSplicePoolCheckPadding(pool->splice_buffer_left_padding);
#if BYPASS_BUFFERPOOL == 1
    return sbufSplicePoolGet(pool->splice_buffer_left_padding);
#else
    if (pool->splice_count == 0)
        refillSpliceBuffers(pool);
    if (pool->splice_count == 0)
        return NULL;
    sbuf_t *buf = pool->splice_buffers[--pool->splice_count];
    sbufSpliceCheckBuffer(buf);
    return buf;
#endif
}

/* No eligible tier means dedicated storage. Both prediction and checkout
 * use the same choice, including the small, medium, large tie order. */
static unsigned bufferpoolSelectBestFit(const buffer_pool_t *pool, uint64_t minimum_payload,
                                        uint16_t minimum_left_padding)
{
    unsigned best = kOrdinaryTierCount;
    for (unsigned i = 0; i < kOrdinaryTierCount; ++i)
    {
        const ordinary_tier_t *tier = &pool->tiers[i];
        if (minimum_payload <= tier->payload_size && minimum_left_padding <= tier->padding &&
            (best == kOrdinaryTierCount || tier->payload_size < pool->tiers[best].payload_size))
            best = i;
    }
    return best;
}

bool bufferpoolQueryBestFit(const buffer_pool_t *pool, uint64_t minimum_payload, uint16_t minimum_left_padding,
                            buffer_pool_fit_t *fit)
{
    const unsigned index   = bufferpoolSelectBestFit(pool, minimum_payload, minimum_left_padding);
    const bool     pooled  = index != kOrdinaryTierCount;
    const uint64_t payload = pooled ? pool->tiers[index].payload_size : minimum_payload;
    uint16_t       padding = pooled ? pool->tiers[index].padding : minimum_left_padding;
    size_t         capacity;
    if (! sbufTryComputeCapacity(payload, padding, &capacity))
        return false;
    padding = sbufAlignLeftPadding(padding);
    *fit    = (buffer_pool_fit_t) {.allocation_charge = sizeof(sbuf_t) + capacity + kSbufAllocationAlignment,
                                   .payload_capacity  = capacity - padding,
                                   .left_padding      = padding,
                                   .pooled            = pooled};
    return true;
}

sbuf_t *bufferpoolGetBestFit(buffer_pool_t *pool, size_t minimum_payload, uint16_t minimum_left_padding)
{
    const unsigned index = bufferpoolSelectBestFit(pool, minimum_payload, minimum_left_padding);
    if (index != kOrdinaryTierCount)
        return checkoutOrdinary(pool, index);
    bufferpoolDebugCheckThreadAccess(pool);
    return sbufCreateWithPadding(minimum_payload, minimum_left_padding);
}

sbuf_t *bufferpoolTryGetBestFit(buffer_pool_t *pool, uint64_t minimum_payload, uint16_t minimum_left_padding)
{
    size_t capacity;
    if (! sbufTryComputeCapacity(minimum_payload, minimum_left_padding, &capacity))
        return NULL;
    return bufferpoolGetBestFit(pool, (size_t) minimum_payload, minimum_left_padding);
}

void bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *b)
{
    assert(pool != NULL && b != NULL);
    bufferpoolDebugCheckThreadAccess(pool);

    if (sbufIsSplice(b))
    {
        sbufSpliceDiscard(b);
#if BUFFER_POOL_DEBUG == 1
        if (UNLIKELY(! sbufSpliceIsReusable(b)))
        {
            LOGF("bufferpoolReuseBuffer: splice payload and pipe must be empty after discard");
            abortProgramNow(1);
        }
#endif
#if BYPASS_BUFFERPOOL != 1
        if (sbufIsPooledSplice(b))
        {
            /* A retired entry has no pipe and must leave the inventory. */
            const splice_buffer_metadata_t metadata = sbufSpliceMetadata(b);
            if (metadata.pipefd[0] >= 0)
            {
                sbufSplicePoolCheckPadding(pool->splice_buffer_left_padding);
                b->capacity = (size_t) b->initial_headroom + SPLICE_BUFFER_STORAGE_SIZE;
                if (pool->splice_count == kSpliceBufferLocalCacheLimit)
                    shrinkSpliceBuffers(pool);
                pool->splice_buffers[pool->splice_count++] = b;
                return;
            }
        }
#endif
        sbufDestroySplice(b);
        return;
    }

#if BYPASS_BUFFERPOOL != 1
    // Equal geometry returns to large, then medium, then small. Total capacity
    // alone cannot distinguish writable space from initial headroom.
    for (size_t i = 0; i < ARRAY_SIZE(tierPreference); ++i)
    {
        ordinary_tier_t *tier = &pool->tiers[tierPreference[i]];
        if (bufferMatchesTier(b, tier))
        {
            sbufReset(b);
            cacheOrdinaryBuffer(pool, tier, b);
            return;
        }
    }
#endif
    sbufDestroy(b);
}

void bufferpoolResetThreadOwnership(buffer_pool_t *pool)
{
    assert(pool != NULL);

#if POOL_THREAD_CHECK
    /*
     * This is deliberately a plain store: the API requires the former owner to
     * be joined and all other access to be quiesced before ownership moves.
     */
    pool->tid = 0;
#else
    discard pool;
#endif
}

sbuf_t *sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict b1, sbuf_t *restrict b2)
{
    b1 = sbufConcat(b1, b2);
    bufferpoolReuseBuffer(pool, b2);
    return b1;
}

sbuf_t *sbufDuplicateByPool(buffer_pool_t *pool, const sbuf_t *b)
{
    const size_t payload_size = sbufGetTotalCapacityNoPadding(b);
    const size_t length       = sbufGetLength(b);
    // A prepend can use more than the fresh destination's payload capacity.
    if (length > payload_size)
        return sbufDuplicate(b);
    for (size_t i = 0; i < ARRAY_SIZE(tierPreference); ++i)
    {
        const unsigned index = tierPreference[i];
        if (pool->tiers[index].payload_size != payload_size)
            continue;
        sbuf_t *copy = checkoutOrdinary(pool, index);
        sbufSetLength(copy, length);
        sbufWriteBuf(copy, b, length);
        sbufSetRecalculateChecksum(copy, sbufGetRecalculateChecksum(b));
        return copy;
    }
    return sbufDuplicate(b);
}

void bufferpoolUpdateAllocationPaddings(buffer_pool_t *pool, uint16_t large_buffer_left_padding,
                                        uint16_t medium_buffer_left_padding, uint16_t small_buffer_left_padding,
                                        uint16_t splice_buffer_left_padding)
{
    const uint16_t large =
        max(pool->tiers[kBufferPoolTierLarge].padding, sbufAlignLeftPadding(large_buffer_left_padding));
    const uint16_t medium =
        max(pool->tiers[kBufferPoolTierMedium].padding, sbufAlignLeftPadding(medium_buffer_left_padding));
    const uint16_t small =
        max(pool->tiers[kBufferPoolTierSmall].padding, sbufAlignLeftPadding(small_buffer_left_padding));
    const uint16_t splice = max(pool->splice_buffer_left_padding, sbufAlignLeftPadding(splice_buffer_left_padding));
    sbufSplicePoolCheckPadding(splice);
    if (large == pool->tiers[kBufferPoolTierLarge].padding && medium == pool->tiers[kBufferPoolTierMedium].padding &&
        small == pool->tiers[kBufferPoolTierSmall].padding && splice == pool->splice_buffer_left_padding)
        return;

    assert(! pool->tiers[kBufferPoolTierSmall].count && ! pool->tiers[kBufferPoolTierMedium].count &&
           ! pool->tiers[kBufferPoolTierLarge].count && ! pool->splice_count);
    pool->tiers[kBufferPoolTierLarge].padding  = large;
    pool->tiers[kBufferPoolTierMedium].padding = medium;
    pool->tiers[kBufferPoolTierSmall].padding  = small;
    pool->splice_buffer_left_padding           = splice;
}

/* Validate all pool geometry before installing callbacks on any master.
 * Use the allocation helper so rounding near UINT32_MAX cannot wrap. */
static bool bufferpoolTryRoundBufferSize(uint32_t requested, uint32_t *rounded_out)
{
    size_t rounded = 0;
    if (requested == 0 || ! sbufTryComputeCapacity(requested, 0, &rounded))
    {
        return false;
    }
    /* The capacity helper retains the uint32_t geometry ceiling for every target. */
    assert(rounded <= UINT32_MAX);
    *rounded_out = (uint32_t) rounded;
    return true;
}

void bufferpoolCachedTierCountsForTest(const buffer_pool_t *pool, uint32_t *large_count, uint32_t *small_count,
                                       uint32_t *splice_count, uint32_t *medium_count)
{
    assert(pool != NULL);
    assert(large_count != NULL);
    assert(small_count != NULL);
    if (medium_count != NULL)
        *medium_count = pool->tiers[kBufferPoolTierMedium].count;
    *large_count = pool->tiers[kBufferPoolTierLarge].count;
    *small_count = pool->tiers[kBufferPoolTierSmall].count;
    if (splice_count != NULL)
    {
        *splice_count = pool->splice_count;
    }
}

buffer_pool_t *bufferpoolCreate(master_pool_t *mp_large, master_pool_t *mp_medium, master_pool_t *mp_small,
                                uint32_t bufcount, uint32_t large_buffer_size, uint32_t medium_buffer_size,
                                uint32_t small_buffer_size, uint32_t splice_payload_limit,
                                uint32_t waiting_budget_basis)
{
    size_t array_bytes;
    if (! mp_large || ! mp_medium || ! mp_small || bufcount == 0 || bufcount > UINT32_MAX / 2U ||
        ! memoryTryComputeArraySize(2U * bufcount, sizeof(master_pool_item_t *), &array_bytes) ||
        splice_payload_limit == 0 || splice_payload_limit > INT_MAX || waiting_budget_basis == 0 ||
        waiting_budget_basis > INT_MAX || ! bufferpoolTryRoundBufferSize(large_buffer_size, &large_buffer_size) ||
        ! bufferpoolTryRoundBufferSize(medium_buffer_size, &medium_buffer_size) ||
        ! bufferpoolTryRoundBufferSize(small_buffer_size, &small_buffer_size))
        return NULL;

    buffer_pool_t *pool = memoryAllocate(sizeof(*pool));

    *pool = (buffer_pool_t) {
        .width                = bufcount,
        .free_threshold       = bufcount + bufcount / 3U,
        .splice_payload_limit = splice_payload_limit,
        .waiting_budget_basis = waiting_budget_basis,
        .tiers =
            {
                [kBufferPoolTierLarge]  = {.master = mp_large, .payload_size = large_buffer_size},
                [kBufferPoolTierMedium] = {.master = mp_medium, .payload_size = medium_buffer_size},
                [kBufferPoolTierSmall]  = {.master = mp_small, .payload_size = small_buffer_size},
            },
    };
    for (unsigned i = 0; i < kOrdinaryTierCount; ++i)
    {
        ordinary_tier_t *tier = &pool->tiers[i];
        tier->buffers         = memoryAllocate(array_bytes);
#ifdef DEBUG
        memorySet(tier->buffers, 0xFE, array_bytes);
#endif
        masterpoolInstallCallBacks(tier->master, createOrdinaryBuffer, destroyOrdinaryBuffer);
    }
    return pool;
}

void bufferpoolDestroy(buffer_pool_t *pool)
{
    if (! pool)
        return;
    for (unsigned i = 0; i < kOrdinaryTierCount; ++i)
    {
        ordinary_tier_t *tier = &pool->tiers[i];
        for (uint32_t j = 0; j < tier->count; ++j)
            sbufDestroy(tier->buffers[j]);
        memoryFree(tier->buffers);
    }
    for (uint32_t i = 0; i < pool->splice_count; ++i)
        sbufDestroySplice(pool->splice_buffers[i]);
    memoryFree(pool);
}
