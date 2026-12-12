#include "MuxCommon/credit/ledger.h"

#include "MuxCommon/credit/packed.h"
#include "MuxCommon/mux_wire.h"

_Static_assert(kMuxCreditFloor % kMuxPackedBlockBytes == 0 && kMuxMaxDataFrameLength % kMuxPackedBlockBytes == 0,
               "Local floor and minimum window must be whole packed blocks");
_Static_assert((uint32_t) kMuxCreditFloor <= (uint32_t) kMuxMaxDataFrameLength,
               "A minimum local window must cover the protected floor");

enum
{
    kWindowStart      = 4U * 1024U * 1024U,
    kWindowFeedbackMs = 1000,
    kWindowIdleMs     = 30000
};

uint32_t muxWindowInitial(const mux_credit_params_t *limits)
{
    return min(limits->child, max(limits->floor, (uint32_t) kWindowStart));
}

void muxWindowRestart(mux_window_t *window, uint32_t initial, uint64_t now_ms)
{
    if (now_ms - window->since_ms >= kWindowIdleMs)
        *window = (mux_window_t) {.size = initial};
}

void muxWindowAdmit(mux_window_t *window, const mux_credit_t *tx, uint64_t now_ms)
{
    const uint64_t debt = tx->committed - tx->released;
    assert(debt && debt <= window->size);
    // At least half the current window must retire to reach this exact
    // offset. Replenishing released bytes cannot move the checkpoint.
    if (! window->checkpoint && 2 * debt >= window->size)
    {
        window->checkpoint = tx->committed;
        window->since_ms   = now_ms;
    }
    // An exact fit alone could be the end of a burst. Require either a
    // retained suffix or another admission after filling the window.
    if (window->full)
        window->refilled = true;
    if (debt == window->size)
        window->full = true;
}

void muxWindowProgress(mux_window_t *window, const mux_credit_t *tx, uint32_t hard, bool pending, uint64_t now_ms)
{
    if (window->checkpoint && tx->released >= window->checkpoint)
    {
        // One matching round trip, including batching and reverse queuing.
        // A coalesced RELEASE can complete only this one round.
        if (window->full && (pending || window->refilled) && now_ms - window->since_ms <= kWindowFeedbackMs)
        {
            window->size += min(window->size, hard - window->size);
            window->stalled = false;
        }
        window->checkpoint = 0;
        window->full       = false;
        window->refilled   = false;
    }
    if (tx->released == tx->committed)
        window->since_ms = now_ms;
}

void muxWindowPause(mux_window_t *window, uint32_t initial)
{
    // Cancel the sample even on the first stall. A second stall before
    // a healthy round reduces only future admissions, never ledger debt.
    if (window->stalled)
        window->size = max(initial, window->size / 2U);
    window->stalled    = ! window->stalled;
    window->checkpoint = 0;
    window->full       = false;
    window->refilled   = false;
}

bool muxCreditValidate(const mux_credit_params_t *limits)
{
    if (limits->slots == 0 || limits->floor == 0 || limits->floor > limits->child ||
        limits->child < kMuxMaxDataFrameLength)
        return false;

    // One session must be able to borrow its entire window with all other
    // floors protected. The product and sum of these 32-bit values fit in 64 bits.
    return (uint64_t) (limits->slots - 1U) * limits->floor + limits->child <= limits->parent;
}

typedef struct
{
    size_t   block_charge;
    uint64_t child_overhead;
    uint64_t parent_overhead;
} mux_credit_cost_t;

static bool muxCreditCost(uint32_t slots, uint16_t padding, mux_credit_cost_t *cost)
{
    size_t scratch;
    if (slots == 0 || ! muxPackedCharge(kMuxPackedBlockBytes, padding, &cost->block_charge) ||
        ! muxPackedCharge(kMuxMaxDataFrameLength, padding, &scratch))
        return false;

    // Two partial blocks per queue. The iterative receiver reconstructs at
    // most one first frame at a time, so scratch is shared across slots.
    // Reinserting a partial head can also duplicate one block in Debug.
    // Adding one byte converts the strict receive limits into inclusive costs.
    const uint64_t partial   = 2ULL * cost->block_charge;
    const uint64_t temporary = scratch + cost->block_charge;
    cost->child_overhead     = partial + temporary + 1U;
    cost->parent_overhead    = partial * slots + temporary + kMuxCreditAssemblyMargin + 1U;
    return true;
}

bool muxCreditMinimums(uint32_t slots, uint16_t padding, uint64_t *child_min, uint64_t *parent_min)
{
    mux_credit_cost_t cost;
    if (! muxCreditCost(slots, padding, &cost))
        return false;

    const uint64_t payload = (uint64_t) (slots - 1U) * kMuxCreditFloor + kMuxMaxDataFrameLength;
    *child_min             = cost.child_overhead + (kMuxMaxDataFrameLength / kMuxPackedBlockBytes) * cost.block_charge;
    *parent_min            = cost.parent_overhead + (payload / kMuxPackedBlockBytes) * cost.block_charge;
    return true;
}

static uint32_t muxCreditPayloadLimit(size_t limit, uint64_t overhead, size_t block_charge)
{
    if (limit <= overhead)
        return 0;
    const uint64_t blocks = (limit - overhead) / block_charge;
    return (uint32_t) min(blocks, UINT32_MAX / kMuxPackedBlockBytes) * kMuxPackedBlockBytes;
}

bool muxCreditGeometry(uint32_t slots, size_t child_limit, size_t parent_limit, uint16_t padding,
                       mux_credit_params_t *limits)
{
    mux_credit_cost_t cost;
    if (! muxCreditCost(slots, padding, &cost))
        return false;

    const uint32_t parent = muxCreditPayloadLimit(parent_limit, cost.parent_overhead, cost.block_charge);
    const uint64_t others = (uint64_t) (slots - 1U) * kMuxCreditFloor;
    if (parent < others + kMuxMaxDataFrameLength)
        return false;

    const uint32_t child = muxCreditPayloadLimit(child_limit, cost.child_overhead, cost.block_charge);
    if (child < kMuxMaxDataFrameLength)
        return false;

    *limits = (mux_credit_params_t) {
        .slots = slots, .floor = kMuxCreditFloor, .child = min(child, parent - (uint32_t) others), .parent = parent};
    return true;
}

bool muxCreditInit(mux_credit_pool_t *pool, const mux_credit_params_t *limits, uint32_t negotiated_slots)
{
    if (negotiated_slots == 0 || negotiated_slots > limits->slots || ! muxCreditValidate(limits))
        return false;

    *pool =
        (mux_credit_pool_t) {.limits = *limits, .shared_capacity = limits->parent - negotiated_slots * limits->floor};
    pool->limits.slots = negotiated_slots;
    return true;
}

static uint32_t muxCreditShared(uint64_t outstanding, uint32_t floor)
{
    assert(outstanding <= UINT32_MAX);
    return outstanding > floor ? (uint32_t) outstanding - floor : 0U;
}

uint32_t muxCreditAvailable(const mux_credit_pool_t *pool, const mux_credit_t *credit, uint32_t window)
{
    assert(credit->released <= credit->committed && pool->shared_used <= pool->shared_capacity);
    const uint64_t outstanding = credit->committed - credit->released;
    const uint32_t ceiling     = min(window, pool->limits.child);
    if (outstanding >= ceiling)
        return 0;

    // At least one floor is reserved, so the sum with shared free fits in uint32_t.
    const uint32_t floor      = pool->limits.floor;
    const uint32_t own        = outstanding < floor ? floor - (uint32_t) outstanding : 0U;
    const uint32_t free_bytes = pool->shared_capacity - pool->shared_used + own;
    const uint32_t available  = min(free_bytes, ceiling - (uint32_t) outstanding);
    return (uint32_t) MIN_U64(available, UINT64_MAX - credit->committed);
}

bool muxCreditCommit(mux_credit_pool_t *pool, mux_credit_t *credit, uint32_t window, uint32_t n)
{
    if (n > muxCreditAvailable(pool, credit, window))
        return false;

    const uint64_t before = credit->committed - credit->released;
    const uint32_t floor  = pool->limits.floor;
    pool->shared_used += muxCreditShared(before + n, floor) - muxCreditShared(before, floor);
    credit->committed += n;
    return true;
}

bool muxCreditRelease(mux_credit_pool_t *pool, mux_credit_t *credit, uint64_t offset)
{
    if (offset > credit->committed || offset < credit->released)
        return false;

    const uint32_t floor  = pool->limits.floor;
    const uint32_t before = muxCreditShared(credit->committed - credit->released, floor);
    const uint32_t after  = muxCreditShared(credit->committed - offset, floor);
    assert(before <= pool->shared_used);
    pool->shared_used -= before - after;
    credit->released = offset;
    return true;
}
