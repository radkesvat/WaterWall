#ifndef MUX_COMMON_MUX_LIMITS_H_
#define MUX_COMMON_MUX_LIMITS_H_

#include "wwapi.h"

/* Discard locally owned queue entries. The caller settles its scalar aggregate using the returned charge. */
static inline size_t muxDiscardRetainedQueue(buffer_queue_t *queue, buffer_pool_t *pool)
{
    size_t  charge = 0;
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(queue)) != NULL)
    {
        const size_t cost = sbufGetQueueCharge(buf);
        if (UNLIKELY(charge > SIZE_MAX - cost))
        {
            printError("Mux: discarded resource charge overflow");
            abortProgramNow(1);
        }
        charge += cost;
        bufferpoolReuseBuffer(pool, buf);
    }
    return charge;
}

typedef struct mux_limits_s
{
    uint32_t max_children;
    uint32_t child_buffer_limit;
    uint32_t parent_buffer_limit;
    uint32_t parent_write_limit;
    uint32_t detached_buffer_limit;
    uint32_t detached_child_limit;
    uint32_t child_buffer_resume_threshold;
    uint32_t parent_write_pause_threshold;
    uint32_t parent_write_resume_threshold;
} mux_limits_t;

typedef struct mux_admission_defaults_s
{
    uint32_t memory_reserve;
    uint32_t fallback_live_children;
} mux_admission_defaults_t;

/**
 * Test whether adding a candidate charge would reach a nonzero hard limit.
 *
 * The subtraction form deliberately avoids evaluating current + candidate, so
 * even an unrepresentable projected sum is rejected without wrapping.
 */
static inline bool muxQueueChargeWouldReachLimit(size_t current, size_t candidate, size_t limit)
{
    assert(limit != 0);
    return current >= limit || candidate >= limit - current;
}

enum
{
    // L2 is the default core RAM profile.
    kMuxDefaultMaxChildrenPerParent       = 10000,
    kMuxDefaultChildBufferLimit           = 128 * 1024 * 1024,
    kMuxDefaultParentBufferLimit          = 512 * 1024 * 1024,
    kMuxDefaultChildBufferResumeThreshold = 512 * 1024,
    kMuxDefaultParentWriteLimit           = 512 * 1024 * 1024,
    kMuxDefaultParentWritePauseThreshold  = kMuxDefaultParentWriteLimit / 4,
    kMuxDefaultParentWriteResumeThreshold = 4 * 1024 * 1024,

    kMuxMinimumDetachedBufferLimit = 2 * 1024 * 1024,
    kMuxMaximumDetachedBufferLimit = 256 * 1024 * 1024,
    kMuxMinimumDetachedChildLimit  = 4096,
    kMuxMaximumDetachedChildLimit  = 12000,
    kMuxDetachedLimitUnlimited     = 0,
    kMuxRamProfileTierMaximum      = 5,

    kMuxDefaultMaxLiveChildren            = 0,
    kMuxDefaultInitialChildIdleTimeoutMs  = 10U * 1000U,
    kMuxDefaultActiveChildIdleTimeoutMs   = 300U * 1000U,
    kMuxDefaultMemoryHighWatermarkPercent = 85,
    kMuxDefaultMemoryLowWatermarkPercent  = 80,

    kMuxMinimumAdmissionMemoryReserve    = 16U * 1024U * 1024U,
    kMuxMaximumAdmissionMemoryReserve    = 128U * 1024U * 1024U,
    kMuxMinimumAdmissionFallbackChildren = 20480,
    kMuxMaximumAdmissionFallbackChildren = 60000,
};

_Static_assert(kMuxMaximumDetachedBufferLimit <= INT_MAX,
               "Mux detached byte defaults must remain representable by JSON integer parsing");
_Static_assert(kMuxMaximumDetachedChildLimit <= INT_MAX,
               "Mux detached child defaults must remain representable by JSON integer parsing");
_Static_assert(kMuxDefaultMaxChildrenPerParent <= INT_MAX,
               "Mux per-parent child default must remain representable by JSON integer parsing");
_Static_assert(kMuxDefaultMaxLiveChildren <= INT_MAX,
               "Mux aggregate child default must remain representable by JSON integer parsing");
_Static_assert(kMuxDefaultInitialChildIdleTimeoutMs <= INT_MAX,
               "Mux initial child idle default must remain representable by JSON integer parsing");
_Static_assert(kMuxDefaultActiveChildIdleTimeoutMs <= INT_MAX,
               "Mux active child idle default must remain representable by JSON integer parsing");
_Static_assert(kMuxMaximumAdmissionMemoryReserve <= INT_MAX,
               "Mux admission reserve defaults must remain representable by JSON integer parsing");
_Static_assert(kMuxMaximumAdmissionFallbackChildren <= INT_MAX,
               "Mux admission fallback defaults must remain representable by JSON integer parsing");

// Profile enum values are pool-sizing weights. Use contiguous indices for the tables.
static inline uint32_t muxRamProfileTier(uint32_t ram_profile)
{
    switch (ram_profile)
    {
    case kRamProfileS1Memory:
        return 0;
    case kRamProfileS2Memory:
        return 1;
    case kRamProfileM1Memory:
        return 2;
    case kRamProfileM2Memory:
        return 3;
    case kRamProfileL1Memory:
        return 4;
    case kRamProfileL2Memory:
        return 5;
    default:
        assert(false);
        return 0;
    }
}

/**
 * Size both Mux protocols from the local RAM profile. Credit Mux must fit
 * the protected slots and a full first frame in the parent receive budget.
 * Derive watermarks before applying independent JSON overrides.
 */
static inline mux_limits_t muxGetDefaultLimits(uint32_t ram_profile)
{
    enum
    {
        kMiB = 1024 * 1024
    };
    static const struct
    {
        uint32_t slots, child, parent, write, detached;
    } profiles[] = {
        {128, 4 * kMiB, 8 * kMiB, 4 * kMiB, kMuxMinimumDetachedBufferLimit},
        {512, 8 * kMiB, 32 * kMiB, 16 * kMiB, 8 * kMiB},
        {1024, 16 * kMiB, 64 * kMiB, 32 * kMiB, 16 * kMiB},
        {2048, 32 * kMiB, 128 * kMiB, 64 * kMiB, 32 * kMiB},
        {4096, 64 * kMiB, 256 * kMiB, 128 * kMiB, 128 * kMiB},
        {kMuxDefaultMaxChildrenPerParent,
         kMuxDefaultChildBufferLimit,
         kMuxDefaultParentBufferLimit,
         kMuxDefaultParentWriteLimit,
         kMuxMaximumDetachedBufferLimit},
    };
    _Static_assert(ARRAY_SIZE(profiles) == kMuxRamProfileTierMaximum + 1, "Missing Mux profile");
    const uint32_t tier        = muxRamProfileTier(ram_profile);
    const uint32_t write_limit = profiles[tier].write;
    const uint32_t detached_children =
        kMuxMinimumDetachedChildLimit +
        (((kMuxMaximumDetachedChildLimit - kMuxMinimumDetachedChildLimit) * tier) + (kMuxRamProfileTierMaximum / 2U)) /
            kMuxRamProfileTierMaximum;

    return (mux_limits_t) {
        .max_children                  = profiles[tier].slots,
        .child_buffer_limit            = profiles[tier].child,
        .parent_buffer_limit           = profiles[tier].parent,
        .parent_write_limit            = write_limit,
        .detached_buffer_limit         = profiles[tier].detached,
        .detached_child_limit          = detached_children,
        .child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold,
        .parent_write_pause_threshold  = write_limit / 4U,
        .parent_write_resume_threshold = min(write_limit / 16U, (uint32_t) kMuxDefaultParentWriteResumeThreshold),
    };
}

/**
 * Select the default MuxServer admission reserve and conservative fallback
 * child ceiling for the configured RAM profile.
 *
 * The memory reserve is rounded to the nearest 512 KiB.
 * Admission defaults are independent of detached-drain budgets. The fallback
 * ceilings are explicit so each RAM profile retains its exact configured default.
 */
static inline mux_admission_defaults_t muxGetDefaultAdmissionLimits(uint32_t ram_profile)
{
    const uint32_t tier = muxRamProfileTier(ram_profile);

    enum
    {
        kReserveStep  = 512U * 1024U,
        kMinimumUnits = kMuxMinimumAdmissionMemoryReserve / kReserveStep,
        kMaximumUnits = kMuxMaximumAdmissionMemoryReserve / kReserveStep,
    };

    const uint32_t reserve_units =
        kMinimumUnits +
        (((kMaximumUnits - kMinimumUnits) * tier) + (kMuxRamProfileTierMaximum / 2U)) / kMuxRamProfileTierMaximum;
    static const uint32_t fallback_children[] = {
        kMuxMinimumAdmissionFallbackChildren, 28385, 36290, 44190, 52095, kMuxMaximumAdmissionFallbackChildren};

    return (mux_admission_defaults_t) {
        .memory_reserve         = reserve_units * kReserveStep,
        .fallback_live_children = fallback_children[tier],
    };
}

#endif // MUX_COMMON_MUX_LIMITS_H_
