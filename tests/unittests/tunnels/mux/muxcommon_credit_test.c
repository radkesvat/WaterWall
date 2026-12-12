/*
 * CTest: waterwall.muxcommon_credit_unit
 * Exercise per-direction arithmetic independently of callbacks or transport.
 * Compare real dedicated-buffer charges with strict geometry requirements.
 * A deterministic model recomputes all outstanding and reserved bytes after
 * every operation. The node fixtures own wire ordering and slot lifetimes.
 */
#include "MuxCommon/credit/ledger.h"
#include "MuxCommon/credit/packed.h"
#include "MuxCommon/mux_wire.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

enum
{
    kKiB = 1024,
    kMiB = 1024 * kKiB
};

static size_t actualCharge(size_t bytes, uint16_t padding)
{
    sbuf_t      *buf    = sbufCreateWithPadding(bytes, padding);
    const size_t charge = sbufGetQueueCharge(buf);
    sbufDestroy(buf);
    return charge;
}

static void testGeometry(void)
{
    const uint16_t      paddings[] = {0, 1, 32, 33, 128, 65504};
    mux_credit_params_t offer;
    for (size_t i = 0; i < ARRAY_SIZE(paddings); ++i)
    {
        const uint16_t padding = paddings[i];
        const size_t   block   = actualCharge(kMuxPackedBlockBytes, padding);
        const size_t   scratch = actualCharge(kMuxMaxDataFrameLength, padding) + block;
        const uint32_t slots   = 13;
        const size_t   payload = kMiB + (slots - 1) * kMuxCreditFloor;
        const size_t   child   = (kMiB / kMuxPackedBlockBytes + 2) * block + scratch;
        const size_t parent = (payload / kMuxPackedBlockBytes + 2 * slots) * block + scratch + kMuxCreditAssemblyMargin;

        uint64_t child_min, parent_min;
        require(muxCreditMinimums(slots, padding, &child_min, &parent_min) && child_min == child + 1 &&
                    parent_min == parent + 1,
                "reported minimum budgets disagree with actual packed allocations");
        require(! muxCreditGeometry(slots, child, parent + 1, padding, &offer), "child limit equality accepted");
        require(! muxCreditGeometry(slots, child + 1, parent, padding, &offer), "parent limit equality accepted");
        require(muxCreditGeometry(slots, child + 1, parent + 1, padding, &offer) && muxCreditValidate(&offer) &&
                    offer.slots == slots && offer.floor == kMuxCreditFloor && offer.child == kMiB &&
                    offer.parent == payload,
                "minimum budgets failed to cover one complete first frame");
        require(muxCreditGeometry(slots, child + 2 * block, parent + block, padding, &offer) && offer.child == kMiB &&
                    offer.parent == payload,
                "partial storage or unborrowable bytes enlarged a window");
    }

    require(muxCreditGeometry(10000, 128 * kMiB, 512 * kMiB, 64, &offer) && muxCreditValidate(&offer),
            "default receive limits refused");
    const size_t cost      = actualCharge(kMuxPackedBlockBytes, 64);
    const size_t temporary = actualCharge(kMuxMaxDataFrameLength, 64) + cost;
    require(offer.child % kMuxPackedBlockBytes == 0 && offer.parent % kMuxPackedBlockBytes == 0 &&
                (offer.child / kMuxPackedBlockBytes + 2) * cost + temporary < 128 * kMiB &&
                (offer.parent / kMuxPackedBlockBytes + 2 * offer.slots) * cost + temporary + kMuxCreditAssemblyMargin <
                    512 * kMiB,
            "derived windows do not bound charged capacity");
    require(! muxCreditGeometry(0, SIZE_MAX, SIZE_MAX, 0, &offer) &&
                ! muxCreditGeometry(UINT32_MAX, SIZE_MAX, SIZE_MAX, 0, &offer) &&
                ! muxCreditGeometry(1, SIZE_MAX, SIZE_MAX, UINT16_MAX, &offer) &&
                ! muxCreditGeometry(1, SIZE_MAX, 0, 0, &offer) && offer.slots == 10000,
            "invalid geometry accepted or an invalid offer published");
}

static void testNegotiation(void)
{
    const mux_credit_params_t invalid[] = {{0, 1, kMiB, kMiB},
                                           {1, 0, kMiB, kMiB},
                                           {1, 1, kMiB - 1, kMiB},
                                           {2, kMiB + 1, kMiB, 3 * kMiB},
                                           {2, 1, kMiB, kMiB},
                                           {UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX}};
    mux_credit_pool_t         tx, rx;
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
        require(! muxCreditValidate(&invalid[i]) && ! muxCreditInit(&tx, &invalid[i], 1),
                "negotiating fewer slots masked an invalid peer offer");

    const mux_credit_params_t peer  = {4, kMiB, kMiB, 4 * kMiB};
    const mux_credit_params_t local = {3, kKiB, 2 * kMiB, 8 * kMiB};
    require(! muxCreditInit(&tx, &peer, 0) && ! muxCreditInit(&rx, &local, 4), "invalid slot selection accepted");
    require(muxCreditInit(&tx, &peer, 3) && muxCreditInit(&rx, &local, 3) && tx.limits.slots == 3 &&
                tx.shared_capacity == kMiB && rx.shared_capacity == 8 * kMiB - 3 * kKiB,
            "asymmetric offers did not use the same reduced slot count");
    mux_credit_t cid = {0};
    require(muxCreditAvailable(&tx, &cid, UINT32_MAX) == kMiB && muxCreditAvailable(&rx, &cid, UINT32_MAX) == 2 * kMiB,
            "working window overrode directional hard limits");
}

static void testProtectedFloors(void)
{
    const mux_credit_params_t limits = {3, 16 * kKiB, kMiB, kMiB + 32 * kKiB};
    mux_credit_pool_t         pool;
    mux_credit_t              bulk = {0}, other = {0}, echo = {0};
    require(muxCreditInit(&pool, &limits, 3), "valid floor geometry rejected");
    require(muxCreditCommit(&pool, &bulk, limits.child, kMiB - 8 * kKiB) &&
                muxCreditCommit(&pool, &other, limits.child, 12 * kKiB) &&
                muxCreditAvailable(&pool, &other, limits.child) == 12 * kKiB,
            "remaining floor and shared free were not combined");
    require(! muxCreditCommit(&pool, &other, limits.child, 12 * kKiB + 1) &&
                muxCreditCommit(&pool, &other, limits.child, 12 * kKiB) && pool.shared_used == pool.shared_capacity &&
                other.committed == 24 * kKiB,
            "failed or exact-fit admission charged incorrectly");
    require(muxCreditAvailable(&pool, &bulk, limits.child) == 0 &&
                muxCreditAvailable(&pool, &echo, limits.child) == limits.floor &&
                muxCreditCommit(&pool, &echo, limits.child, limits.floor) &&
                muxCreditRelease(&pool, &echo, echo.committed) && pool.shared_used == pool.shared_capacity,
            "a stalled sender starved another slot or spent its floor");
    require(muxCreditRelease(&pool, &other, 10 * kKiB) && muxCreditRelease(&pool, &other, 10 * kKiB) &&
                ! muxCreditRelease(&pool, &other, 1) && ! muxCreditRelease(&pool, &other, other.committed + 1) &&
                pool.shared_capacity - pool.shared_used == 8 * kKiB && other.released == 10 * kKiB &&
                muxCreditAvailable(&pool, &other, limits.child) == 10 * kKiB,
            "incorrect release across the floor");
    require(muxCreditAvailable(&pool, &other, 1) == 0 && muxCreditCommit(&pool, &other, 1, 0) &&
                ! muxCreditCommit(&pool, &other, 1, 1),
            "window shrink revoked existing debt or admitted new bytes");
    require(muxCreditRelease(&pool, &bulk, bulk.committed) && muxCreditRelease(&pool, &other, other.committed) &&
                pool.shared_used == 0,
            "terminal retirement leaked debt");
}

static void testOffsetLimit(void)
{
    const mux_credit_params_t limits = {1, 1, UINT32_MAX, UINT32_MAX};
    mux_credit_pool_t         pool;
    mux_credit_t              cid = {UINT32_MAX, UINT32_MAX};
    require(muxCreditInit(&pool, &limits, 1) && muxCreditCommit(&pool, &cid, UINT32_MAX, UINT32_MAX) &&
                cid.committed == 2ULL * UINT32_MAX && pool.shared_used == UINT32_MAX - 1 &&
                muxCreditRelease(&pool, &cid, cid.committed) && pool.shared_used == 0,
            "32-bit carry changed maximum cumulative offset or charge");
    cid = (mux_credit_t) {UINT64_MAX - 17, UINT64_MAX - 17};
    require(muxCreditAvailable(&pool, &cid, UINT32_MAX) == 17 && ! muxCreditCommit(&pool, &cid, UINT32_MAX, 18) &&
                muxCreditCommit(&pool, &cid, UINT32_MAX, 17) && cid.committed == UINT64_MAX &&
                muxCreditRelease(&pool, &cid, UINT64_MAX) && muxCreditAvailable(&pool, &cid, UINT32_MAX) == 0,
            "cumulative offsets wrapped or final release restored offset space");
}

static void testAdaptiveBounds(void)
{
    const mux_credit_params_t small = {1, kKiB, kMiB, kMiB};
    const mux_credit_params_t large = {1, 5 * kMiB + 1, 7 * kMiB, 7 * kMiB};
    const mux_credit_params_t wide  = {1, UINT32_MAX - 2, UINT32_MAX, UINT32_MAX};
    require(muxWindowInitial(&small) == kMiB && muxWindowInitial(&large) == large.floor,
            "starting target ignored the hard limit or protected floor");

    // Both the offset and doubled size would wrap with unchecked addition.
    mux_window_t window = {.size = muxWindowInitial(&wide)};
    mux_credit_t tx     = {.committed = UINT64_MAX, .released = UINT64_MAX - window.size};
    muxWindowAdmit(&window, &tx, 0);
    tx.released = UINT64_MAX;
    muxWindowProgress(&window, &tx, wide.child, true, 1);
    require(window.size == UINT32_MAX, "growth overflowed at the end of the offset space");
    muxWindowPause(&window, wide.floor);
    muxWindowPause(&window, wide.floor);
    require(window.size == wide.floor, "shrink went below the negotiated floor");

    window = (mux_window_t) {.size = muxWindowInitial(&large)};
    tx     = (mux_credit_t) {.committed = large.floor / 2};
    muxWindowAdmit(&window, &tx, 0);
    require(! window.checkpoint, "odd target rounded its half-window checkpoint down");
    ++tx.committed;
    muxWindowAdmit(&window, &tx, 1);
    tx.committed = large.floor;
    muxWindowAdmit(&window, &tx, 2);
    tx.released = large.floor / 2;
    muxWindowProgress(&window, &tx, large.child, true, 3);
    require(window.size == large.floor, "less than half the round grew the window");
    ++tx.released;
    muxWindowProgress(&window, &tx, large.child, true, 4);
    require(window.size == large.child, "growth missed a non-power-of-two hard cap");
}

static void testFeedbackRounds(void)
{
    const mux_credit_params_t limits  = {2, kMuxCreditFloor, 32 * kMiB, 64 * kMiB};
    const uint32_t            initial = muxWindowInitial(&limits);
    require(initial == 4 * kMiB, "incorrect adaptive start");
    // The sample begins at the matching byte, even if filling the rest
    // takes time. Pending demand alone cannot grow a shared-limited sender.
    const struct
    {
        uint32_t admitted;
        bool     pending;
        uint64_t elapsed_ms;
        uint32_t expected;
    } cases[] = {
        {initial - 1, true, 1000, initial},
        {initial, false, 1000, initial},
        {initial, true, 1001, initial},
        {initial, true, 1000, 2 * initial},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        mux_window_t window = {.size = initial};
        mux_credit_t tx     = {.committed = initial / 2};
        muxWindowAdmit(&window, &tx, 10);
        tx.committed = cases[i].admitted;
        muxWindowAdmit(&window, &tx, 500);
        tx.released = tx.committed;
        muxWindowProgress(&window, &tx, limits.child, cases[i].pending, 10 + cases[i].elapsed_ms);
        require(window.size == cases[i].expected,
                "growth requires a full window, continuing demand and a prompt matching release");
    }

    mux_window_t window = {.size = initial};
    mux_credit_t tx     = {.committed = initial / 2};
    muxWindowAdmit(&window, &tx, 10);
    tx.committed = initial;
    muxWindowAdmit(&window, &tx, 11);
    tx.released = 1;
    muxWindowProgress(&window, &tx, limits.child, false, 12);
    ++tx.committed;
    muxWindowAdmit(&window, &tx, 13);
    tx.released = initial / 2;
    muxWindowProgress(&window, &tx, limits.child, false, 14);
    require(window.size == 2 * initial, "a refill moved the checkpoint or lost evidence of demand");
    tx.released = tx.committed;
    muxWindowProgress(&window, &tx, limits.child, true, 15);
    require(window.size == 2 * initial, "one round triggered multiple increases");
    muxWindowRestart(&window, initial, 30014);
    require(window.size == 2 * initial, "a brief idle period reset the window");
    muxWindowRestart(&window, initial, 30015);
    require(window.size == initial, "a drained stream retained its large window through sustained idle");
}

static void testStalledWindowDebt(void)
{
    const mux_credit_params_t limits  = {2, kMuxCreditFloor, 32 * kMiB, 64 * kMiB};
    const uint32_t            initial = muxWindowInitial(&limits);
    mux_credit_pool_t         pool;
    mux_credit_t              tx     = {0};
    mux_window_t              window = {.size = 2 * initial};
    require(muxCreditInit(&pool, &limits, 2) && muxCreditCommit(&pool, &tx, window.size, window.size),
            "could not fill the enlarged window");
    muxWindowAdmit(&window, &tx, 10);
    muxWindowPause(&window, initial);
    require(! window.checkpoint && window.size == 2 * initial, "first pause did not invalidate just the sample");
    muxWindowPause(&window, initial);
    require(window.size == initial && tx.committed == 2 * initial && ! tx.released &&
                pool.shared_used == 2 * initial - limits.floor && ! muxCreditCommit(&pool, &tx, window.size, 1),
            "shrinking revoked existing debt or admitted a new byte");
    require(muxCreditRelease(&pool, &tx, initial), "release after a stall was rejected");
    muxWindowProgress(&window, &tx, limits.child, true, 11);
    require(! muxCreditAvailable(&pool, &tx, window.size) && muxCreditRelease(&pool, &tx, initial + 1) &&
                muxCreditAvailable(&pool, &tx, window.size) == 1,
            "stale sample enlarged a shrunken window or left a byte unavailable");
    require(muxCreditRelease(&pool, &tx, tx.committed) && ! pool.shared_used, "shrink leaked a shared debit");
}

// Fixed seed for reproducibility. This generator is local to the model.
static uint32_t nextSample(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void testReferenceModel(void)
{
    enum
    {
        kSlots = 17
    };
    const mux_credit_params_t limits = {kSlots, 12345, 2 * kMiB, 3 * kMiB};
    mux_credit_pool_t         pool;
    mux_credit_t              records[kSlots] = {0};
    uint64_t                  sent[kSlots] = {0}, ack[kSlots] = {0};
    uint32_t                  seed = 0xb52a6387U;
    require(muxCreditInit(&pool, &limits, kSlots), "model offer rejected");
    for (unsigned step = 0; step < 50000; ++step)
    {
        const unsigned id     = nextSample(&seed) % kSlots;
        const uint32_t window = nextSample(&seed) % (3 * kMiB);
        const uint32_t debt   = (uint32_t) (sent[id] - ack[id]);
        // Reserve every other slot's outstanding bytes or its entire floor,
        // whichever is larger. This model never consults incremental shared usage.
        uint64_t room = limits.parent;
        for (unsigned i = 0; i < kSlots; ++i)
            if (i != id)
                room -= MAX_U64(sent[i] - ack[i], limits.floor);
        const uint64_t cap       = MIN_U64(room, min(window, limits.child));
        const uint32_t available = cap > debt ? (uint32_t) (cap - debt) : 0;
        require(muxCreditAvailable(&pool, &records[id], window) == available, "model and available credit diverged");

        const uint32_t op = nextSample(&seed) % 6;
        if (op < 3)
        {
            const uint32_t n = op == 0 ? available : op == 1 ? available + 1 : nextSample(&seed) % kMiB;
            require(muxCreditCommit(&pool, &records[id], window, n) == (n <= available), "wrong commit decision");
            if (n <= available)
                sent[id] += n;
        }
        else
        {
            const uint64_t offset = op == 3   ? sent[id]
                                    : op == 4 ? ack[id] + nextSample(&seed) % (debt + 1)
                                              : sent[id] + 1;
            require(muxCreditRelease(&pool, &records[id], offset) == (offset <= sent[id]), "wrong release decision");
            if (offset <= sent[id])
                ack[id] = offset;
        }

        uint64_t shared = 0, total = 0;
        for (unsigned i = 0; i < kSlots; ++i)
        {
            require(records[i].committed == sent[i] && records[i].released == ack[i], "session offsets diverged");
            const uint64_t outstanding = sent[i] - ack[i];
            require(outstanding <= limits.child, "child exceeded hard limit");
            total += outstanding;
            if (outstanding > limits.floor)
                shared += outstanding - limits.floor;
        }
        require(pool.shared_used == shared && total <= limits.parent, "shared debit diverged from reference sum");
    }
}

int main(void)
{
    TEST_RUN_CASE(testGeometry);
    TEST_RUN_CASE(testNegotiation);
    TEST_RUN_CASE(testProtectedFloors);
    TEST_RUN_CASE(testOffsetLimit);
    TEST_RUN_CASE(testAdaptiveBounds);
    TEST_RUN_CASE(testFeedbackRounds);
    TEST_RUN_CASE(testStalledWindowDebt);
    TEST_RUN_CASE(testReferenceModel);
    return 0;
}
