/*
 * Covers: HttpCommon receive cursor and stream retention.
 * Setup: Managed TCP wire and a registered worker for cursor cleanup.
 * Checks: bounded slices, byte/charge boundaries,
 *         empty recycling, destruction, charge-driven compaction and many-fragment retention.
 * Limits: HTTP parser and callback-lifetime behavior belong to the node fixtures.
 * CTest: waterwall.http_receive_unit.
 */
#include "HttpCommon/buffers.h"
#include "HttpCommon/http1.h"
#include "HttpCommon/receive.h"
#include "http_input_fixture.h"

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
    const uint32_t   length = 3 * kHttpReceiveSliceBytes + 3;
    http_test_wire_t wire   = httpTestOpen();
    sbuf_t          *source = makeBuffer(length, length, 0);
    sbufSetRecalculateChecksum(source, true);
    httpTestPush(&wire, source);
    uint32_t received = 0;
    while (httpTestLength(&wire))
    {
        const size_t count = min(httpTestLength(&wire), (size_t) kHttpReceiveSliceBytes);
        sbuf_t      *slice = httpTestTake(&wire, count);
        checkBody(slice, received);
        received += sbufGetLength(slice);
        require(httpTestLength(&wire) == length - received, "stale HTTP slice cursor");
        require(sbufGetHeadroom(slice) >= bufferpoolGetLargeBufferPadding(pool), "slice lost onward padding");
        if (received < length)
        {
            require(count == kHttpReceiveSliceBytes && sbufGetQueueCharge(slice) < 2 * kHttpReceiveSliceBytes,
                    "slice exceeded its storage bound");
            require(! sbufGetRecalculateChecksum(slice), "a partial range inherited packet metadata");
        }
        else
            require(slice == source && sbufGetRecalculateChecksum(slice), "final whole transfer changed metadata");
        bufferpoolReuseBuffer(pool, slice);
    }
    require(received == length && ! lineInputCost(wire.line, true).charge, "final slice truncated or remained charged");

    httpTestPush(&wire, makeBuffer(length, length, 0));
    sbuf_t      *slice  = httpTestTake(&wire, kHttpReceiveSliceBytes);
    const size_t before = recycled;
    tunnelFailLine(http_test.owner, wire.line);
    require(! lineIsAlive(wire.line) && recycled == before + 1, "abandoned cursor was not recycled exactly once");
    checkBody(slice, 0);
    bufferpoolReuseBuffer(pool, slice);
    httpTestClose(&wire);
}

static void caseSettle(buffer_pool_t *pool)
{
    testCaseSet("HTTP unread storage compacts large allocations and coalesces tiny deliveries");
    http_test_wire_t wire = httpTestOpen();
    httpTestPush(&wire, makeBuffer(4U << 20, 3, 0));
    require(httpTestLength(&wire) == 3 && lineInputCost(wire.line, true).charge < kHttpReceiveSliceBytes,
            "small suffix retained an oversized allocation");
    sbuf_t *body = httpTestTake(&wire, 3);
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
        httpTestPush(&wire, one);
    }
    require(httpTestLength(&wire) == fragments && lineInputCost(wire.line, true).charge < kHttpReceiveSliceBytes,
            "one allocation per tiny fragment exhausted the reader");
    body = httpTestTake(&wire, fragments);
    checkBody(body, 0);
    bufferpoolReuseBuffer(pool, body);

    const size_t previous_recycled = recycled;
    httpTestPush(&wire, makeBuffer(4U << 20, 0, 0));
    require(! tunnelInputHasItem(http_test.reader, wire.line, true) && ! lineInputCost(wire.line, true).charge &&
                recycled == previous_recycled + 1,
            "empty stream delivery retained an allocation");
    httpTestClose(&wire);
}

typedef struct header_probe_s
{
    bool   valid;
    char  *text;
    size_t length;
} header_probe_t;

static void inspectHeader(stream_input_t *stream, void *argument)
{
    header_probe_t *probe = argument;
    probe->valid          = http1PeekHeader(stream, &probe->text, &probe->length);
    if (probe->text)
        streamConsume(stream, probe->length);
}

static void caseHeaderBoundary(void)
{
    testCaseSet("HTTP header limit counts framing and excludes the coalesced body");
    static const char start[] = "GET / HTTP/1.1\r\nX-Fill: ";
    uint8_t           bytes[kHttp1MaxHeaderBytes + 1];
    memorySet(bytes, 'x', sizeof(bytes));
    memoryCopy(bytes, start, sizeof(start) - 1);
    http_test_wire_t wire = httpTestOpen();
    httpTestBytes(&wire, bytes, kHttp1MaxHeaderBytes);
    header_probe_t probe = {0};
    httpTestRun(&wire, inspectHeader, &probe);
    require(probe.valid && ! probe.text && httpTestLength(&wire) == kHttp1MaxHeaderBytes,
            "exact-limit unfinished header was consumed or rejected");
    httpTestBytes(&wire, bytes + kHttp1MaxHeaderBytes, 1);
    const size_t original = lineInputCost(wire.line, true).charge;
    httpTestRun(&wire, inspectHeader, &probe);
    require(! probe.valid && ! probe.text && httpTestLength(&wire) == sizeof(bytes) &&
                lineInputCost(wire.line, true).charge == original,
            "over-limit header changed its unread input");
    httpTestClose(&wire);

    wire = httpTestOpen();
    memoryCopy(bytes + kHttp1MaxHeaderBytes - 4, "\r\n\r\n!", 5);
    httpTestBytes(&wire, bytes, kHttp1MaxHeaderBytes - 1);
    httpTestBytes(&wire, bytes + kHttp1MaxHeaderBytes - 1, 2);
    httpTestRun(&wire, inspectHeader, &probe);
    require(probe.valid && probe.text && probe.length == kHttp1MaxHeaderBytes &&
                ! memcmp(probe.text, bytes, probe.length) && httpTestLength(&wire) == 1,
            "split delimiter changed the header extent");
    memoryFree(probe.text);
    sbuf_t *body = httpTestTake(&wire, 1);
    require(sbufGetRawPtr(body)[0] == '!', "header inspection consumed body bytes");
    bufferpoolReuseBuffer(wire.pool, body);
    httpTestClose(&wire);
}

static void caseHttp2DataRefusal(void)
{
    testCaseSet("HTTP/2 DATA refusal recycles the refused chunk and leaves the batch for cleanup");
    http_test_wire_t wire    = httpTestOpen();
    http_receive_t   receive = {.wire = wire.line};
    bufferqueueInitEmpty(&receive.h2_chunks);
    /* Inject refusal on the second chunk. The production FIFO is bounded
     * by one nghttp2 feed and has no separate byte budget. */
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {.bytes = 1, .charge = SIZE_MAX});
    bufferqueueAttachBudget(&receive.h2_chunks, &budget);
    const uint8_t bytes[] = {7, 9};
    require(httpReceiveHttp2Data(&receive, false, bytes, 1) == 0, "HTTP/2 rejected the first DATA chunk");
    const size_t before = recycled;
    require(httpReceiveHttp2Data(&receive, false, bytes + 1, 1) == NGHTTP2_ERR_CALLBACK_FAILURE &&
                recycled == before + 1 && bufferqueueGetEntryCount(&receive.h2_chunks) == 1 &&
                sbufGetRawPtr(bufferqueueFront(&receive.h2_chunks))[0] == bytes[0],
            "HTTP/2 lost the admitted DATA chunk or leaked the refused one");
    httpReceiveDestroy(&receive, wire.pool);
    require(recycled == before + 2, "HTTP/2 retained a pending DATA chunk after cleanup");
    bufferbudgetAssertEmpty(&budget);
    httpTestClose(&wire);
}

static void caseDecodedBatch(buffer_pool_t *pool)
{
    testCaseSet("HTTP/2 WebSocket decoded storage enforces its exact batch ceiling");
    http_receive_t receive = {0};
    uint8_t        data[kHttpReceiveSliceBytes];
    for (size_t i = 0; i < sizeof(data); ++i)
        data[i] = pattern(i);
    require(httpReceiveWebSocketPush(&receive, pool, data, 125) &&
                httpReceiveWebSocketPush(&receive, pool, data, sizeof(data)),
            "exact decoded batch was rejected");
    sbuf_t *retained = receive.decoded;
    require(! httpReceiveWebSocketPush(&receive, pool, data, 1) && receive.decoded == retained &&
                sbufGetLength(retained) == sizeof(data) + 125 && ! memcmp(sbufGetRawPtr(retained), data, 125) &&
                ! memcmp(sbufGetRawPtr(retained) + 125, data, sizeof(data)),
            "decoded batch overflow was admitted or damaged the retained batch");
    const size_t before = recycled;
    httpReceiveDestroy(&receive, pool);
    require(! receive.decoded && recycled == before + 1, "decoded batch did not release its buffer exactly once");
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
    httpTestSetup();
    caseFrameBuffer(kRamProfileS1Memory);
    caseFrameBuffer(kRamProfileM1Memory);
    caseReceiveCursor(http_test.pool);
    caseSettle(http_test.pool);
    caseHeaderBoundary();
    caseHttp2DataRefusal();
    caseDecodedBatch(http_test.pool);
    httpTestTeardown();
    puts("http_receive_test: all checks passed");
    return 0;
}
