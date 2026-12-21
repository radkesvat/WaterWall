/*
 * Covers: HttpCommon receive cursor and stream retention.
 * Setup: Real standalone pools and a registered worker for cursor cleanup.
 * Checks: bounded slices, byte/charge boundaries,
 *         empty recycling, destruction, charge-driven compaction and many-fragment retention.
 * Limits: HTTP parser and callback-lifetime behavior belong to the node fixtures.
 * CTest: waterwall.http_receive_unit.
 */
#include "HttpCommon/buffers.h"
#include "HttpCommon/receive.h"
#include "fixtures/worker_registry_fixture.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static size_t recycled;

void __real_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer)
{
    ++recycled;
    __real_bufferpoolReuseBuffer(pool, buffer);
}

static uint8_t pattern(size_t offset)
{
    return (uint8_t) ((offset * 131U + 29U) % 251U);
}

static sbuf_t *makeBuffer(uint32_t capacity, uint32_t length, size_t offset)
{
    sbuf_t *buffer = sbufCreateWithPadding(capacity, 0);
    sbufSetLength(buffer, length);
    for (uint32_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buffer)[i] = pattern(offset + i);
    return buffer;
}

static void checkBody(sbuf_t *buffer, size_t offset)
{
    require(buffer != NULL && sbufGetLength(buffer) > 0 && sbufGetLength(buffer) <= kHttpReceiveSliceBytes,
            "receive helper returned an empty or oversized slice");
    const uint8_t *bytes = sbufGetRawPtr(buffer);
    for (uint32_t i = 0; i < sbufGetLength(buffer); ++i)
        require(bytes[i] == pattern(offset + i), "receive helper changed bytes or FIFO ordering");
}

static void caseReceiveCursor(buffer_pool_t *pool)
{
    testCaseSet("HTTP publishes the unread suffix before handing off each slice");
    const uint32_t length  = 3 * kHttpReceiveSliceBytes + 3;
    http_receive_t receive = {.active = makeBuffer(length, length, 0)};
    sbufSetRecalculateChecksum(receive.active, true);
    uint32_t received = 0;
    while (receive.active != NULL)
    {
        sbuf_t *slice = httpReceiveTakeSlice(&receive.active, pool);
        checkBody(slice, received);
        received += sbufGetLength(slice);
        require(sbufGetRecalculateChecksum(slice), "slice lost checksum marker");
        if (receive.active != NULL)
        {
            require(sbufGetLength(receive.active) == length - received &&
                        sbufGetLength(slice) == kHttpReceiveSliceBytes,
                    "cursor or slice size changed");
            require(sbufGetHeadroom(slice) >= bufferpoolGetLargeBufferPadding(pool) &&
                        sbufGetQueueCharge(slice) < 2 * kHttpReceiveSliceBytes,
                    "slice lost padding or bounded storage");
        }
        bufferpoolReuseBuffer(pool, slice);
    }
    require(received == length, "final slice truncated");
    receive.active      = makeBuffer(length, length, 0);
    sbuf_t      *slice  = httpReceiveTakeSlice(&receive.active, pool);
    const size_t before = recycled;
    httpReceiveDestroy(&receive, pool);
    require(recycled == before + 1, "abandoned cursor was not recycled exactly once");
    checkBody(slice, 0);
    bufferpoolReuseBuffer(pool, slice);
}

static void caseSettle(buffer_pool_t *pool)
{
    testCaseSet("HTTP stream settlement compacts retained storage without changing bytes");
    buffer_stream_t stream = bufferstreamCreate(pool, 0);
    bufferstreamPush(&stream, makeBuffer(4U << 20, 3, 0));
    require(bufferstreamGetCharge(&stream) > kHttpReceiveStreamCharge, "oversized allocation fixture is too small");
    require(httpReceiveSettle(&stream, kHttpReceiveStreamBytes), "small incomplete suffix was rejected");
    require(bufferstreamGetLength(&stream) == 3 && bufferstreamGetCharge(&stream) <= kHttpReceiveStreamCharge,
            "small suffix retained an oversized allocation");
    sbuf_t *body = bufferstreamReadExact(&stream, 3);
    checkBody(body, 0);
    bufferpoolReuseBuffer(pool, body);

    const size_t fragments = 1025;
    for (size_t i = 0; i < fragments; ++i)
    {
        sbuf_t        *one  = makeBuffer(1, 0, 0);
        const uint32_t skip = sbufGetWritableCapacity(one) - 1;
        sbufSetLength(one, skip);
        sbufShiftRight(one, skip);
        sbufSetLength(one, 1);
        sbufGetMutablePtr(one)[0] = pattern(i);
        bufferstreamPush(&stream, one);
    }
    require(bufferstreamGetEntryCount(&stream) == fragments, "separate-entry fixture unexpectedly coalesced");
    const size_t fragment_charge = bufferstreamGetCharge(&stream);
    require(fragment_charge < kHttpReceiveStreamCharge && httpReceiveSettle(&stream, kHttpReceiveStreamBytes) &&
                bufferstreamGetEntryCount(&stream) == fragments && bufferstreamGetCharge(&stream) == fragment_charge,
            "charge-fitting fragments were compacted solely because of their count");
    body = bufferstreamFullRead(&stream);
    checkBody(body, 0);
    require(sbufGetLength(body) == fragments, "many-fragment read lost bytes");
    bufferpoolReuseBuffer(pool, body);

    bufferstreamPush(&stream, makeBuffer(kHttpReceiveStreamBytes, kHttpReceiveStreamBytes, 0));
    require(httpReceiveSettle(&stream, kHttpReceiveStreamBytes), "exact stream byte allowance was rejected");
    bufferstreamPush(&stream, makeBuffer(1, 1, 0));
    size_t previous_charge = bufferstreamGetCharge(&stream);
    require(! httpReceiveSettle(&stream, kHttpReceiveStreamBytes), "stream byte allowance plus one was accepted");
    require(bufferstreamGetLength(&stream) == kHttpReceiveStreamBytes + 1 &&
                bufferstreamGetCharge(&stream) == previous_charge,
            "failed settlement changed retained input");
    require(httpReceiveSettle(&stream, kHttpReceiveStreamBytes + 1), "caller-specific byte allowance was ignored");
    bufferstreamEmpty(&stream);

    bufferstreamPush(&stream, makeBuffer(4U << 20, 0, 0));
    size_t previous_recycled = recycled;
    require(httpReceiveSettle(&stream, 0) && bufferstreamGetEntryCount(&stream) == 0 &&
                bufferstreamGetCharge(&stream) == 0 && recycled == previous_recycled + 1,
            "logical-empty stream retained an allocation");
    bufferstreamDestroy(&stream);
}

static void caseFrameBuffer(int profile)
{
    master_pool_t *large  = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *small  = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool   = bufferpoolCreate(large,
                                           medium,
                                           small,
                                           4,
                                           PROPER_LARGE_BUFFER_SIZE(profile),
                                           PROPER_MEDIUM_BUFFER_SIZE(profile),
                                           SMALL_BUFFER_SIZE,
                                           SPLICE_PAYLOAD_LIMIT,
                                           PROPER_WAITING_BUDGET_BASIS(profile));
    require(pool != NULL, "failed to create profile pool");
    bufferpoolUpdateAllocationPaddings(pool, 96, 96, 96, 96);
    sbuf_t *frame = httpFrameBuffer(pool, 16384);
    require(sbufGetHeadroom(frame) >= 96 && sbufGetWritableCapacity(frame) == PROPER_MEDIUM_BUFFER_SIZE(profile),
            "HTTP frame skipped the medium tier or lost chain padding");
    bufferpoolReuseBuffer(pool, frame);
    sbuf_t *data = httpDataBuffer(pool, 16384);
    require(sbufGetHeadroom(data) >= 96 && sbufGetWritableCapacity(data) == 16384,
            "cross-line DATA lost required padding or amplified retained charge");
    bufferpoolReuseBuffer(pool, data);
    bufferpoolDestroy(pool);
    masterpoolMakeEmpty(large);
    masterpoolMakeEmpty(medium);
    masterpoolMakeEmpty(small);
    masterpoolDestroy(large);
    masterpoolDestroy(medium);
    masterpoolDestroy(small);
}

int main(void)
{
    master_pool_t *large  = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *small  = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool   = bufferpoolCreate(large, medium, small, 4, 16384, 65536, 1024, 16384, 16384);
    require(pool != NULL, "failed to create receive-test buffer pool");
    buffer_pool_t *pools[]          = {pool};
    GSTATE.workers_count            = 1;
    GSTATE.shortcut_buffer_pools    = pools;
    test_worker_registry_t registry = {0};
    testWorkerRegistryInstall(&registry);
    registry.slots[0].buffer_pool = pool;
    testWorkerBindWID(0);
    caseFrameBuffer(kRamProfileS1Memory);
    caseFrameBuffer(kRamProfileM1Memory);
    caseReceiveCursor(pool);
    caseSettle(pool);
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&registry);
    GSTATE.shortcut_buffer_pools = NULL;
    bufferpoolDestroy(pool);
    masterpoolMakeEmpty(large);
    masterpoolMakeEmpty(medium);
    masterpoolMakeEmpty(small);
    masterpoolDestroy(large);
    masterpoolDestroy(medium);
    masterpoolDestroy(small);
    puts("http_receive_test: all checks passed");
    return 0;
}
