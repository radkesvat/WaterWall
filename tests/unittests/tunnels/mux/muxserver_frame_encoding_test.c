/*
 * Covers: muxserver frame encoding; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: caseDownstreamFraming, caseLargeCompleteBatchIsDrained, caseCoalescedDataStream,
 * caseParsedTinyFrameUsesAllocationCharge, caseParsedTinyFrameTransfersToDetachedAccounting,
 * caseQueueLimitClosesOnlyServerChild, caseConfiguredResumeThresholdControlsFlowResume,
 * casePerParentAdmissionRejectsWithClose; the driver lists the remaining cases
 * Checks: Assertion labels include: the encoded stream ends inside a frame header; the encoded stream has
 * more frames than the test can hold; the encoded stream ends inside a frame body; a fragment carries a
 * flag other than Data
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxserver_frame_encoding_test_unit
 * Organization: Server Open/Data/Close ordering, pressure and detached accounting use one parent/child
 * ownership fixture and node seam. Client cases and common wire parsing are compiled separately.
 */
/*
 * MuxServer payload framing.
 *
 * Mirror of the MuxClient framing test, minus the Open frame: MuxServer never opens a child, it only answers one.
 * An oversized but valid child payload is fragmented into consecutive DATA frames, and a downstream batch of
 * complete frames is drained instead of being judged an overflow.
 */
#include "MuxServer/structure.h"

#include "test_assert.h"

#define requireEqualCharge(actual, expected, message)                                                                  \
    TEST_EQUAL_SIZE(TEST_FAILURE_QUICK_EXIT, actual, expected, message)

#include "fixtures/failure/tunnel_line_failure_harness.h"

enum
{
    kTestLargeBufferSize = 2u * 1024u * 1024u,
    kTestChildCid        = 11,
    kTestMaxFrames       = 64
};

static uint32_t g_pool_size  = kTestLargeBufferSize;
static uint32_t g_small_size = kTwfDefaultSmallBufferSize;

// ---------------------------------------------------------------------------
// wire helpers
// ---------------------------------------------------------------------------

typedef struct frame_view_s
{
    uint8_t        flags;
    uint32_t       cid;
    uint32_t       length;
    const uint8_t *data;
} frame_view_t;

static uint32_t parseFrames(const uint8_t *bytes, uint32_t len, frame_view_t *out, uint32_t max_frames)
{
    uint32_t offset = 0;
    uint32_t count  = 0;

    while (offset < len)
    {
        twfRequire(len - offset >= kMuxFrameLength, "the encoded stream ends inside a frame header");
        twfRequire(count < max_frames, "the encoded stream has more frames than the test can hold");

        const uint32_t length =
            ((uint32_t) bytes[offset] << 16U) | ((uint32_t) bytes[offset + 1U] << 8U) | bytes[offset + 2U];
        const uint8_t  flags  = bytes[offset + 3U];
        const uint32_t cid    = ((uint32_t) bytes[offset + 4U] << 24U) | ((uint32_t) bytes[offset + 5U] << 16U) |
                             ((uint32_t) bytes[offset + 6U] << 8U) | (uint32_t) bytes[offset + 7U];

        offset += kMuxFrameLength;
        twfRequire(len - offset >= length, "the encoded stream ends inside a frame body");

        out[count++] = (frame_view_t) {.flags = flags, .cid = cid, .length = length, .data = bytes + offset};
        offset += length;
    }

    return count;
}

static void writeFrameHeader(uint8_t *out, uint32_t length, uint8_t flags, uint32_t cid)
{
    out[0] = (uint8_t) (length >> 16U);
    out[1] = (uint8_t) (length >> 8U);
    out[2] = (uint8_t) length;
    out[3] = flags;
    out[4] = (uint8_t) ((cid >> 24U) & 0xFFU);
    out[5] = (uint8_t) ((cid >> 16U) & 0xFFU);
    out[6] = (uint8_t) ((cid >> 8U) & 0xFFU);
    out[7] = (uint8_t) (cid & 0xFFU);
}

static uint8_t patternByte(uint32_t index)
{
    return (uint8_t) ((index * 31U + 17U) & 0xFFU);
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

typedef struct muxserver_fixture_s
{
    twf_worker_env_t env;
    twf_line_pool_t  lines;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *mux;
    tunnel_t        *next;
    line_t          *parent_l;
    line_t          *child_l;
    uint8_t         *capture;
} muxserver_fixture_t;

static void fixtureSetup(muxserver_fixture_t *fixture, uint32_t capture_capacity)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, g_pool_size, g_small_size, kMuxFrameLength * 2);

    fixture->capture = memoryAllocate(capture_capacity);
    twfRequire(fixture->capture != NULL, "failed to allocate the neighbour capture buffer");
    fixture->trace.capture          = fixture->capture;
    fixture->trace.capture_capacity = capture_capacity;

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    twfRequire(fixture->mux != NULL, "failed to create the MuxServer tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->next);

    muxserver_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});

    twfLinePoolSetup(&fixture->lines, fixture->mux->lstate_size, 8);
    fixture->parent_l = twfLinePoolCreateLine(&fixture->lines);
    fixture->child_l  = twfLinePoolCreateLine(&fixture->lines);

    muxserver_lstate_t *parent_ls = lineGetState(fixture->parent_l, fixture->mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture->child_l, fixture->mux);

    muxserverLinestateInitialize(fixture->mux, parent_ls, fixture->parent_l, false, 0);
    muxserverLinestateInitialize(fixture->mux, child_ls, fixture->child_l, true, kTestChildCid);
    muxserverJoinConnection(parent_ls, child_ls);
}

static void fixtureTeardown(muxserver_fixture_t *fixture)
{
    muxserver_lstate_t *parent_ls = fixture->parent_l != NULL ? lineGetState(fixture->parent_l, fixture->mux) : NULL;
    muxserver_lstate_t *child_ls  = fixture->child_l != NULL ? lineGetState(fixture->child_l, fixture->mux) : NULL;

    if (child_ls != NULL && child_ls->l != NULL)
    {
        muxserverLeaveConnection(child_ls);
        muxserverReleaseParentInputForChildClose(parent_ls, child_ls);
        muxserverLinestateDestroy(fixture->mux, child_ls);
    }
    if (parent_ls != NULL && parent_ls->l != NULL)
    {
        muxserverLinestateDestroy(fixture->mux, parent_ls);
    }

    twfRequireNoLeakedBuffers();

    if (fixture->child_l != NULL && lineIsAlive(fixture->child_l))
    {
        lineDestroy(fixture->child_l);
    }
    if (fixture->parent_l != NULL && lineIsAlive(fixture->parent_l))
    {
        lineDestroy(fixture->parent_l);
    }
    masterpoolMakeEmpty(fixture->lines.master);
    twfLinePoolTeardown(&fixture->lines);
    memoryFree(fixture->capture);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->mux);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static sbuf_t *makePatternPayload(muxserver_fixture_t *fixture, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(fixture->env.pool);
    buf         = sbufReserveSpace(buf, length);
    sbufSetLength(buf, length);

    uint8_t *raw = sbufGetMutablePtr(buf);
    for (uint32_t i = 0; i < length; ++i)
    {
        raw[i] = patternByte(i);
    }
    return buf;
}

static size_t pooledBufferCharge(buffer_pool_t *pool, bool small)
{
    sbuf_t      *buf    = small ? bufferpoolGetSmallBuffer(pool) : bufferpoolGetLargeBuffer(pool);
    const size_t charge = sbufGetAllocationCharge(buf);
    bufferpoolReuseBuffer(pool, buf);
    return charge;
}


static void requireReassembledPattern(const frame_view_t *frames, uint32_t frame_count, uint32_t expected_length)
{
    uint32_t consumed = 0;
    for (uint32_t i = 0; i < frame_count; ++i)
    {
        twfRequireEqualU32(frames[i].flags, kMuxFlagData, "a fragment carries a flag other than Data");
        twfRequireEqualU32(frames[i].cid, kTestChildCid, "a fragment carries the wrong connection id");
        twfRequire(frames[i].length <= kMuxMaxDataFrameLength, "a fragment exceeds the per-frame limit");

        for (uint32_t b = 0; b < frames[i].length; ++b)
        {
            twfRequire(frames[i].data[b] == patternByte(consumed + b), "the reassembled payload does not match");
        }
        consumed += frames[i].length;
    }

    twfRequireEqualU32(consumed, expected_length, "the reassembled payload has the wrong length");
}

// ---------------------------------------------------------------------------
// cases
// ---------------------------------------------------------------------------

static void caseDownstreamFraming(uint32_t payload_length, uint32_t expected_frames, const char *case_name)
{
    twfSetCase(case_name);

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, payload_length + (kTestMaxFrames * kMuxFrameLength));

    muxserverTunnelDownStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, payload_length));

    frame_view_t frames[kTestMaxFrames];
    uint32_t     frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, kTestMaxFrames);

    twfRequireEqualU32(frame_count, expected_frames, "the payload produced the wrong frame count");
    requireReassembledPattern(frames, frame_count, payload_length);

    // A second payload must produce the same framing; MuxServer never emits an Open frame.
    fixture.trace.capture_len = 0;
    muxserverTunnelDownStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, payload_length));

    frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, kTestMaxFrames);
    twfRequireEqualU32(frame_count, expected_frames, "the second payload produced the wrong frame count");
    for (uint32_t i = 0; i < frame_count; ++i)
    {
        twfRequire(frames[i].flags != kMuxFlagOpen, "MuxServer emitted an Open frame");
    }
    requireReassembledPattern(frames, frame_count, payload_length);

    fixtureTeardown(&fixture);
}

static void caseLargeCompleteBatchIsDrained(void)
{
    twfSetCase("a batch above the read-stream limit is drained as complete frames");

    enum
    {
        kBatchFrames      = 20,
        kBatchFrameLength = 60000
    };

    const uint32_t batch_bytes = kBatchFrames * (kBatchFrameLength + kMuxFrameLength);
    twfRequire(batch_bytes > kMuxMaxBufferedFrameLength, "the batch must exceed the read-stream limit to be a test");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, batch_bytes + 17U);
    ((muxserver_tstate_t *) tunnelGetState(fixture.mux))->parent_buffer_limit = 4096;

    sbuf_t *batch = bufferpoolGetLargeBuffer(fixture.env.pool);
    batch         = sbufReserveSpace(batch, batch_bytes + kMuxFrameLength + 3U);
    sbufSetLength(batch, batch_bytes + kMuxFrameLength + 3U);

    uint8_t *raw      = sbufGetMutablePtr(batch);
    uint32_t offset   = 0;
    uint32_t produced = 0;
    for (uint32_t f = 0; f < kBatchFrames; ++f)
    {
        writeFrameHeader(raw + offset, kBatchFrameLength, kMuxFlagData, kTestChildCid);
        offset += kMuxFrameLength;
        for (uint32_t b = 0; b < kBatchFrameLength; ++b)
        {
            raw[offset + b] = patternByte(produced + b);
        }
        offset += kBatchFrameLength;
        produced += kBatchFrameLength;
    }

    writeFrameHeader(raw + offset, 17, kMuxFlagData, kTestChildCid);
    memset(raw + offset + kMuxFrameLength, 0x5a, 3);
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, batch);

    twfRequire(lineIsAlive(fixture.parent_l), "the parent line was closed by a batch of complete frames");
    twfRequireEqualU32(fixture.trace.next_payload, kBatchFrames + 1U, "not every complete frame reached the child");
    twfRequireEqualU32(fixture.trace.next_payload_bytes, produced + 3U, "the drained frames lost bytes");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a child was finished while draining legal frames");

    for (uint32_t i = 0; i < produced; ++i)
    {
        twfRequire(fixture.capture[i] == patternByte(i), "the drained frames arrived out of order");
    }

    muxserver_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    twfRequire(splicestreamBodyBytes(parent->parent_state->read_stream) == 0,
               "partial DATA body was retained instead of delivered immediately");
    sbuf_t *tail = bufferpoolGetSmallBuffer(fixture.env.pool);
    memset(sbufGetMutablePtr(tail), 0x5a, 14);
    sbufSetLength(tail, 14);
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, tail);
    twfRequire(fixture.trace.next_payload == kBatchFrames + 2U &&
                   splicestreamLength(parent->parent_state->read_stream) == 0,
               "partial frame after a large complete batch lost its remaining bytes");
    for (uint32_t i = produced; i < produced + 17U; ++i)
        twfRequire(fixture.capture[i] == 0x5a, "partial-frame body after batch changed");
    fixtureTeardown(&fixture);
}

static uint32_t appendInputFrame(uint8_t *raw, uint32_t offset, mux_cid_t cid, uint8_t flag, uint32_t length,
                                 uint8_t fill)
{
    writeFrameHeader(raw + offset, length, flag, cid);
    offset += kMuxFrameLength;
    if (length > 0)
    {
        memorySet(raw + offset, fill, length);
        offset += length;
    }
    return offset;
}

static line_t *createServerSibling(muxserver_fixture_t *fixture, muxserver_lstate_t *parent_ls, mux_cid_t cid)
{
    line_t             *child_l  = twfLinePoolCreateLine(&fixture->lines);
    muxserver_lstate_t *child_ls = lineGetState(child_l, fixture->mux);
    muxserverLinestateInitialize(fixture->mux, child_ls, child_l, true, cid);
    muxserverJoinConnection(parent_ls, child_ls);
    return child_l;
}

static void destroyServerSibling(muxserver_fixture_t *fixture, line_t *child_l)
{
    muxserver_lstate_t *child_ls  = lineGetState(child_l, fixture->mux);
    muxserver_lstate_t *parent_ls = child_ls->parent;
    muxserverLeaveConnection(child_ls);
    muxserverReleaseParentInputForChildClose(parent_ls, child_ls);
    muxserverLinestateDestroy(fixture->mux, child_ls);
    lineDestroy(child_l);
}

static const uint32_t kStreamPayloadLengths[] = {0, 3, 0, 5, 0};

static void caseCoalescedDataStream(bool paused, bool empty_only)
{
    twfSetCase(empty_only ? "empty DATA consumes no child callback or queue entry"
                          : "coalesced DATA preserves stream bytes through child pressure");
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    child_ls->paused              = paused;
    uint8_t  wire[128];
    uint32_t wire_length = 0, payload_bytes = 0;
    for (uint32_t i = 0; i < ARRAY_SIZE(kStreamPayloadLengths); ++i)
    {
        const uint32_t length = empty_only ? 0 : kStreamPayloadLengths[i];
        wire_length = appendInputFrame(wire, wire_length, kTestChildCid, kMuxFlagData, length, (uint8_t) (0xA0U + i));
        payload_bytes += length;
    }
    const uint32_t fragments[] = {3, 1, wire_length - 4U};
    uint32_t       offset      = 0;
    for (uint32_t i = 0; i < ARRAY_SIZE(fragments); ++i)
    {
        sbuf_t *input = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufSetLength(input, fragments[i]);
        sbufWrite(input, wire + offset, fragments[i]);
        offset += fragments[i];
        muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, input);
        if (i < 2)
            twfRequire(fixture.trace.next_payload == 0, "incomplete header reached a child");
    }
    twfRequire(splicestreamLength(parent_ls->parent_state->read_stream) == 0, "complete input remained retained");
    if (paused)
    {
        twfRequire(fixture.trace.next_payload == 0, "DATA crossed child Pause");
        twfRequire(bufferqueueGetLength(&child_ls->pending_child_data) == payload_bytes,
                   "paused child changed stream bytes");
        twfRequire(empty_only ? bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
                              : bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0,
                   "empty DATA retained a queue entry or nonempty DATA was lost");
        twfRequire(empty_only ? bufferqueueGetCharge(&child_ls->pending_child_data) == 0
                              : bufferqueueGetCharge(&child_ls->pending_child_data) > 0,
                   "child retention charge does not match stored data");
        muxserverTunnelDownStreamResume(fixture.mux, fixture.child_l);
    }
    twfRequire(fixture.trace.next_payload_bytes == payload_bytes, "DATA delivery changed byte count");
    if (empty_only)
        twfRequire(fixture.trace.next_payload == 0, "empty DATA produced a Payload notification");
    else
        for (uint32_t i = 0; i < payload_bytes; ++i)
            twfRequire(fixture.capture[i] == (i < 3 ? 0xA1 : 0xA3), "coalescing changed stream order or bytes");
    twfRequire(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0 &&
                   bufferqueueGetCharge(&child_ls->pending_child_data) == 0 &&
                   bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge == 0,
               "drain retained child entries or allocation charges");
    fixtureTeardown(&fixture);
}

static void sendParsedTinyServerData(muxserver_fixture_t *fixture, uint32_t payload_length)
{
    const uint32_t batch_length = (2U * kMuxFrameLength) + payload_length + 1U;
    sbuf_t        *batch        = bufferpoolGetLargeBuffer(fixture->env.pool);
    batch                       = sbufReserveSpace(batch, batch_length);
    sbufSetLength(batch, batch_length);

    uint8_t *raw    = sbufGetMutablePtr(batch);
    uint32_t offset = appendInputFrame(raw, 0, kTestChildCid, kMuxFlagData, payload_length, 0x41);
    offset          = appendInputFrame(raw, offset, kTestChildCid + 1000U, kMuxFlagData, 1, 0x52);
    twfRequireEqualU32(offset, batch_length, "the tiny-frame parser batch has the wrong size");
    muxserverTunnelUpStreamPayload(fixture->mux, fixture->parent_l, batch);
}

static void caseParsedTinyFrameUsesAllocationCharge(uint32_t payload_length, const char *case_name)
{
    twfSetCase(case_name);

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 64);

    muxserver_tstate_t *ts        = tunnelGetState(fixture.mux);
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    const size_t        charge    = pooledBufferCharge(fixture.env.pool, true);
    twfRequire(charge <= UINT32_MAX / 2U, "tiny-frame child charge limit is not representable");

    ts->child_buffer_limit  = (uint32_t) (2U * charge);
    ts->parent_buffer_limit = kMuxParentBufferLimitUnlimited;
    child_ls->paused        = true;
    line_t *sibling_l       = createServerSibling(&fixture, parent_ls, kTestChildCid + 1U);

    sendParsedTinyServerData(&fixture, payload_length);

    twfRequireEqualU32((uint32_t) bufferqueueGetEntryCount(&child_ls->pending_child_data),
                       1,
                       "the first tiny Data frame was not retained exactly once");
    twfRequireEqualU32((uint32_t) bufferqueueGetLength(&child_ls->pending_child_data),
                       payload_length,
                       "tiny Data changed logical queue length semantics");
    const sbuf_t *retained = bufferqueueFront(&child_ls->pending_child_data);
    twfRequire(retained != NULL, "the first tiny Data frame has no retained sbuf");
    requireEqualCharge(sbufGetAllocationCharge(retained), charge, "the parser retained an unexpected buffer geometry");
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       charge,
                       "the first tiny Data frame did not charge its child queue");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       charge,
                       "the first tiny Data frame did not charge its parent aggregate");

    lineRef(fixture.child_l);
    sendParsedTinyServerData(&fixture, payload_length);

    twfRequire(lineIsAlive(fixture.parent_l), "a tiny-frame child limit closed the borrowed parent");
    twfRequire(! lineIsAlive(fixture.child_l), "MuxServer left its owned offending child alive");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "the tiny-frame limit retained offending child state");
    twfRequire(lineIsAlive(sibling_l), "the tiny-frame child limit closed a sibling");
    muxserver_lstate_t *sibling_ls = lineGetState(sibling_l, fixture.mux);
    twfRequire(sibling_ls->parent == parent_ls, "the tiny-frame child limit detached a sibling");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       0,
                       "the tiny-frame child close retained parent allocation charge");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "the tiny-frame limit did not send exactly one Close frame");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "the tiny-frame limit did not finish the owned child once");
    twfRequireOwnedLineReclaimed(fixture.child_l, "MuxServer tiny-frame limit child cleanup");
    fixture.child_l = NULL;

    destroyServerSibling(&fixture, sibling_l);
    fixtureTeardown(&fixture);
}

static void caseParsedTinyFrameTransfersToDetachedAccounting(void)
{
    twfSetCase("MuxServer transfers a parsed one-byte Data allocation through detached drain");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 32);

    muxserver_tstate_t *ts        = tunnelGetState(fixture.mux);
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    const size_t        charge    = pooledBufferCharge(fixture.env.pool, true);
    child_ls->paused              = true;

    sendParsedTinyServerData(&fixture, 1);
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       charge,
                       "the parsed one-byte Data frame did not charge its child queue");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       charge,
                       "the parsed one-byte Data frame did not charge its parent queue");

    muxserverTunnelUpStreamFinish(fixture.mux, fixture.parent_l);
    twfRequire(lineIsAlive(fixture.parent_l), "MuxServer destroyed its borrowed parent after tiny-frame loss");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "tiny-frame parent loss retained parent state");
    muxserver_detached_registry_t *registry = &ts->worker_states[0].detached_registry;
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       charge,
                       "tiny-frame parent loss changed the child allocation charge");
    requireEqualCharge(bufferbudgetGetUsage(&registry->queue_budget).charge,
                       charge,
                       "tiny-frame parent loss did not transfer the exact detached charge");
    twfRequireEqualU32(registry->count, 1, "tiny-frame parent loss lost detached child accounting");

    lineRef(fixture.child_l);
    muxserverTunnelDownStreamResume(fixture.mux, fixture.child_l);
    twfRequire(! lineIsAlive(fixture.child_l), "tiny-frame detached drain left the owned child alive");
    requireEqualCharge(
        bufferbudgetGetUsage(&registry->queue_budget).charge, 0, "tiny-frame detached drain retained aggregate charge");
    twfRequireEqualU32(registry->count, 0, "tiny-frame detached drain retained child accounting");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "tiny-frame detached drain retained child state");
    twfRequireOwnedLineReclaimed(fixture.child_l, "MuxServer tiny-frame detached drain cleanup");
    fixture.child_l = NULL;

    fixtureTeardown(&fixture);
}

static void caseQueueLimitClosesOnlyServerChild(void)
{
    twfSetCase("MuxServer child charge limit closes only the affected owned child");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 32);

    muxserver_tstate_t *ts        = tunnelGetState(fixture.mux);
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    child_ls->paused              = true;

    lineRef(fixture.child_l);
    ts->child_buffer_limit = 1;
    twfRequire(muxserverQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, child_ls, makePatternPayload(&fixture, 1)),
               "child charge limit tore down the server parent");

    twfRequire(lineIsAlive(fixture.parent_l), "child charge limit closed the server parent");
    twfRequire(! lineIsAlive(fixture.child_l), "child charge limit left the owned child alive");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "child charge limit retained child state");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       0,
                       "child charge limit mutated parent charge accounting");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "child charge limit did not send one Close frame");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "child charge limit did not finish the child once");
    twfRequireOwnedLineReclaimed(fixture.child_l, "MuxServer child charge limit child cleanup");
    fixture.child_l = NULL;

    fixtureTeardown(&fixture);
}

static void caseConfiguredResumeThresholdControlsFlowResume(void)
{
    twfSetCase("MuxServer configured child resume threshold controls FlowResume timing");

    enum
    {
        kFirst     = 10,
        kSecond    = 10,
        kThreshold = 5,
    };

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, kFirst + kSecond + kMuxFrameLength);

    muxserver_tstate_t *ts            = tunnelGetState(fixture.mux);
    muxserver_lstate_t *parent_ls     = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *child_ls      = lineGetState(fixture.child_l, fixture.mux);
    ts->child_buffer_resume_threshold = kThreshold;
    child_ls->paused                  = true;
    child_ls->flow_paused_sent        = true;

    twfRequire(muxserverQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, child_ls, makePatternPayload(&fixture, kFirst)),
               "queueing the first paused MuxServer child payload failed");
    twfRequire(muxserverQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, child_ls, makePatternPayload(&fixture, kSecond)),
               "queueing the second paused MuxServer child payload failed");

    muxserverTunnelDownStreamResume(fixture.mux, fixture.child_l);

    twfRequireEqualText(fixture.trace.seq, "PPp", "MuxServer sent FlowResume above its configured threshold");
    twfRequireEqualU32(fixture.trace.next_payload, 2, "MuxServer did not drain both queued child payloads");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "MuxServer did not send exactly one FlowResume frame");
    twfRequire(fixture.capture[kFirst + kSecond + 3U] == kMuxFlagFlowResume,
               "MuxServer emitted the wrong control frame at its configured resume threshold");
    twfRequire(! child_ls->flow_paused_sent, "MuxServer retained its sent-pause latch after FlowResume");

    fixtureTeardown(&fixture);
}

static void casePerParentAdmissionRejectsWithClose(bool blocked)
{
    twfSetCase("MuxServer per-parent admission limit rejects one fresh cid without closing siblings");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, (3U * kMuxFrameLength) + 1U);
    muxserver_tstate_t *ts = tunnelGetState(fixture.mux);
    ts->max_children       = 1;

    if (blocked)
        muxserverTunnelUpStreamPause(fixture.mux, fixture.parent_l);

    const mux_cid_t rejected_cid = kTestChildCid + 100U;
    sbuf_t         *open         = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(open, kMuxFrameLength);
    writeFrameHeader(sbufGetMutablePtr(open), 0, kMuxFlagOpen, rejected_cid);
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, open);

    if (blocked)
    {
        twfRequire(fixture.trace.prev_payload == 0, "rejected Open reply bypassed Pause");
        muxserverTunnelUpStreamResume(fixture.mux, fixture.parent_l);
    }
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    twfRequire(lineIsAlive(fixture.parent_l), "resource rejection closed the healthy borrowed parent");
    twfRequire(lineIsAlive(fixture.child_l), "resource rejection closed an admitted sibling");
    twfRequireEqualU32(parent_ls->children_count, 1, "resource rejection allocated or removed a child");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "resource rejection did not emit exactly one Close frame");
    twfRequireEqualU32(fixture.trace.next_init, 0, "resource rejection initialized a temporary child");

    frame_view_t frame;
    twfRequireEqualU32(parseFrames(fixture.capture, fixture.trace.capture_len, &frame, 1),
                       1,
                       "resource rejection emitted an invalid frame sequence");
    twfRequire(frame.flags == kMuxFlagClose && frame.cid == rejected_cid && frame.length == 0,
               "resource rejection emitted the wrong Close frame");
    fixtureTeardown(&fixture);
}

static void caseDuplicateOpenClosesParent(void)
{
    twfSetCase("MuxServer duplicate Open closes the offending parent");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 1);

    sbuf_t *open = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(open, kMuxFrameLength);
    writeFrameHeader(sbufGetMutablePtr(open), 0, kMuxFlagOpen, kTestChildCid);

    lineRef(fixture.child_l);
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, open);
    twfRequire(! lineIsAlive(fixture.child_l), "duplicate Open left the owned child alive");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "duplicate Open did not close the parent toward its owner");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "duplicate Open did not finish the admitted child");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "duplicate Open retained parent MUX state");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "duplicate Open retained child MUX state");
    twfRequireOwnedLineReclaimed(fixture.child_l, "MuxServer duplicate Open child cleanup");
    fixture.child_l = NULL;

    fixtureTeardown(&fixture);
}

static void destroyFixtureChildIdleTable(muxserver_fixture_t *fixture)
{
    muxserver_tstate_t *ts    = tunnelGetState(fixture->mux);
    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    if (table != NULL)
    {
        twfRequireEqualU32((uint32_t) localidletableGetItemCount(table), 0, "child idle table retained an item");
        localidletableDestroy(table);
        ts->worker_states[0].child_idle_table = NULL;
    }
}

static void caseChildIdlePromotionAndImmediateRemoval(void)
{
    twfSetCase("MuxServer real payload promotes child idle timeout and explicit close removes it immediately");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, (3U * kMuxFrameLength) + 1U);
    muxserver_tstate_t *ts            = tunnelGetState(fixture.mux);
    muxserver_lstate_t *child_ls      = lineGetState(fixture.child_l, fixture.mux);
    ts->initial_child_idle_timeout_ms = 10;
    ts->active_child_idle_timeout_ms  = 100;
    atomicStoreRelaxed(&ts->live_children_count, 1);
    child_ls->child_slot_reserved = true;
    twfRequire(muxserverEnsureChildIdleTable(fixture.mux, child_ls->l),
               "failed to create the fixture child idle table");
    muxserverArmChildIdle(fixture.mux, child_ls);

    const uint64_t initial_deadline = child_ls->child_idle_item->expire_at_ms;
    sbuf_t        *empty            = bufferpoolGetLargeBuffer(fixture.env.pool);
    muxserverTunnelDownStreamPayload(fixture.mux, fixture.child_l, empty);
    twfRequire(! child_ls->child_has_payload_activity && child_ls->child_idle_item->expire_at_ms == initial_deadline,
               "zero-length Data promoted or refreshed the child idle timeout");

    sbuf_t *payload = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0x42;
    muxserverTunnelDownStreamPayload(fixture.mux, fixture.child_l, payload);
    twfRequire(child_ls->child_has_payload_activity && child_ls->child_idle_item->expire_at_ms > initial_deadline,
               "nonempty payload did not promote the child to the active idle timeout");

    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    twfRequireEqualU32((uint32_t) localidletableGetItemCount(table), 1, "armed child idle item is absent");
    lineRef(fixture.child_l);
    muxserverTunnelDownStreamFinish(fixture.mux, fixture.child_l);
    twfRequire(! lineIsAlive(fixture.child_l), "explicit child Finish left the owned child alive");
    twfRequireEqualU32(
        (uint32_t) localidletableGetItemCount(table), 0, "explicit close retained the long active timer item");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "explicit close retained the aggregate child reservation");
    twfRequireOwnedLineReclaimed(fixture.child_l, "MuxServer explicit close timer cleanup");
    fixture.child_l = NULL;

    destroyFixtureChildIdleTable(&fixture);
    fixtureTeardown(&fixture);
}

static void casePeerCloseDropsLateFramesAndKeepsSiblingProgress(void)
{
    twfSetCase("MuxServer drops same-batch late non-Open frames for a draining cid while a sibling progresses");

    enum
    {
        kFirst       = 11,
        kLate        = 13,
        kSibling     = 17,
        kSiblingCid  = kTestChildCid + 1U,
        kBatchFrames = 7,
        kBatchBytes  = (kBatchFrames * kMuxFrameLength) + kFirst + kLate + kSibling
    };

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, kFirst + kSibling);

    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    child_ls->paused              = true;
    line_t *sibling_l             = createServerSibling(&fixture, parent_ls, kSiblingCid);

    sbuf_t *batch = bufferpoolGetLargeBuffer(fixture.env.pool);
    batch         = sbufReserveSpace(batch, kBatchBytes);
    sbufSetLength(batch, kBatchBytes);
    uint8_t *raw    = sbufGetMutablePtr(batch);
    uint32_t offset = 0;
    offset          = appendInputFrame(raw, offset, kTestChildCid, kMuxFlagData, kFirst, 0x31);
    offset          = appendInputFrame(raw, offset, kTestChildCid, kMuxFlagClose, 0, 0);
    offset          = appendInputFrame(raw, offset, kTestChildCid, kMuxFlagData, kLate, 0x7e);
    offset          = appendInputFrame(raw, offset, kTestChildCid, kMuxFlagFlowPause, 0, 0);
    offset          = appendInputFrame(raw, offset, kTestChildCid, kMuxFlagFlowResume, 0, 0);
    offset          = appendInputFrame(raw, offset, kTestChildCid, kMuxFlagClose, 0, 0);
    offset          = appendInputFrame(raw, offset, kSiblingCid, kMuxFlagData, kSibling, 0x52);
    twfRequireEqualU32(offset, kBatchBytes, "the mixed MuxServer input batch has the wrong size");

    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, batch);

    twfRequire(lineIsAlive(fixture.parent_l), "late terminal frames killed the borrowed parent");
    twfRequire(lineIsAlive(fixture.child_l), "late control frames killed the terminal owned child");
    twfRequire(child_ls->close_state == kMuxServerChildClosePeerDraining,
               "same-batch Close did not retain the server cid for ordered draining");
    twfRequire(child_ls->parent == parent_ls, "same-batch Close removed the blocked server cid from routing");
    twfRequire(! child_ls->child_flow.peer_flow_paused && ! child_ls->child_flow.parent_write_paused,
               "late server flow-control frames changed terminal child source state");
    twfRequireEqualU32((uint32_t) bufferqueueGetLength(&child_ls->pending_child_data),
                       kFirst,
                       "late server Data changed the terminal child's retained FIFO");
    const sbuf_t *retained = bufferqueueFront(&child_ls->pending_child_data);
    twfRequire(retained != NULL, "the pre-Close server payload queue has no retained buffer");
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       sbufGetAllocationCharge(retained),
                       "late server Data changed child retained-charge accounting");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       bufferqueueGetCharge(&child_ls->pending_child_data),
                       "late server Data changed parent retained-charge accounting");
    twfRequireEqualU32(parent_ls->children_count, 2, "late control frames changed the owned child inventory");
    twfRequireEqualU32(fixture.trace.next_init, 0, "late control frames initialized a replacement owned child");
    twfRequireEqualU32(
        fixture.trace.next_payload, 1, "the writable server sibling did not progress in the same parser pass");
    twfRequireEqualU32(fixture.trace.next_payload_bytes,
                       kSibling,
                       "late terminal server Data was delivered or sibling bytes were lost");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "duplicate server Close completed the blocked child early");

    lineRef(fixture.child_l);
    muxserverTunnelDownStreamResume(fixture.mux, fixture.child_l);
    twfRequire(! lineIsAlive(fixture.child_l), "server terminal drain left its owned child alive");
    twfRequireEqualU32(fixture.trace.next_payload, 2, "server retained pre-Close payload was not delivered once");
    twfRequireEqualU32(fixture.trace.next_payload_bytes,
                       kSibling + kFirst,
                       "server terminal drain delivered bytes after Close or lost pre-Close bytes");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "server terminal drain did not finish exactly once");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "server terminal child state survived ordered drain");
    for (uint32_t i = 0; i < kSibling; ++i)
    {
        twfRequire(fixture.capture[i] == 0x52, "the server sibling payload was reordered or corrupted");
    }
    for (uint32_t i = kSibling; i < kSibling + kFirst; ++i)
    {
        twfRequire(fixture.capture[i] == 0x31, "the server pre-Close payload was reordered or corrupted");
    }
    twfRequireOwnedLineReclaimed(fixture.child_l, "MuxServer same-batch peer Close");
    fixture.child_l = NULL;

    destroyServerSibling(&fixture, sibling_l);
    fixtureTeardown(&fixture);
}

static void caseDetachedConfiguration(void)
{
    twfSetCase("MuxServer detached backlog configuration follows RAM profile and validates overrides");

    static const struct
    {
        uint32_t ram_profile;
        uint32_t buffer_limit;
        uint32_t child_limit;
    } profiles[] = {
        {kRamProfileS1Memory, 32U * 1024U * 1024U, 4096},
        {kRamProfileS2Memory, 77U * 1024U * 1024U, 5677},
        {kRamProfileM1Memory, 122U * 1024U * 1024U, 7258},
        {kRamProfileM2Memory, 166U * 1024U * 1024U, 8838},
        {kRamProfileL1Memory, 211U * 1024U * 1024U, 10419},
        {kRamProfileL2Memory, 256U * 1024U * 1024U, 12000},
    };

    const uint32_t previous_ram_profile = GSTATE.ram_profile;
    node_t         node                 = {0};

    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i)
    {
        GSTATE.ram_profile = profiles[i].ram_profile;
        cJSON *settings    = cJSON_Parse("{}");
        twfRequire(settings != NULL, "failed to create default MuxServer settings");
        node.node_settings_json = settings;

        tunnel_t *mux = muxserverTunnelCreate(&node);
        twfRequire(mux != NULL, "profile-derived detached MuxServer settings were rejected");
        muxserver_tstate_t *ts = tunnelGetState(mux);
        twfRequire(ts->keepalive, "MuxServer keepalive must default on");
        twfRequireEqualU32(ts->child_buffer_limit, 134217728U, "default MuxServer child buffer limit must be 128 MiB");
        twfRequireEqualU32(
            ts->detached_buffer_limit, profiles[i].buffer_limit, "profile-derived MuxServer byte limit drifted");
        twfRequireEqualU32(
            ts->detached_child_limit, profiles[i].child_limit, "profile-derived MuxServer child limit drifted");
        twfRequireEqualU32(
            ts->child_buffer_resume_threshold, 524288U, "default MuxServer child resume threshold must be 512 KiB");
        twfRequireEqualU32(
            ts->max_children, kMuxDefaultMaxChildrenPerParent, "default MuxServer per-parent child limit drifted");
        twfRequireEqualU32(ts->max_live_children, 0, "default MuxServer aggregate child limit must be unlimited");
        twfRequireEqualU32(ts->memory_low_watermark_percent, 80, "default MuxServer memory low watermark must be 80");
        twfRequireEqualU32(
            ts->memory_reserve, profiles[i].buffer_limit / 2U, "profile-derived MuxServer admission reserve drifted");
        twfRequireEqualU32(ts->memory_fallback_max_live_children,
                           profiles[i].child_limit * 5U,
                           "profile-derived MuxServer fallback child ceiling drifted");
        twfRequireEqualU32(ts->initial_child_idle_timeout_ms,
                           kMuxDefaultInitialChildIdleTimeoutMs,
                           "default MuxServer initial child idle timeout drifted");
        twfRequireEqualU32(ts->active_child_idle_timeout_ms,
                           kMuxDefaultActiveChildIdleTimeoutMs,
                           "default MuxServer active child idle timeout drifted");
        muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
        cJSON_Delete(settings);
    }

    GSTATE.ram_profile = kRamProfileL2Memory;
    cJSON *settings    = cJSON_Parse("{\"child-buffer-limit\":1000,\"child-buffer-resume-threshold\":2000,"
                                     "\"detached-buffer-limit\":0,\"detached-child-limit\":9}");
    twfRequire(settings != NULL, "failed to create explicit MuxServer settings");
    node.node_settings_json = settings;
    tunnel_t *mux           = muxserverTunnelCreate(&node);
    twfRequire(mux != NULL, "explicit detached MuxServer settings were rejected");
    muxserver_tstate_t *ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->detached_buffer_limit, 0, "MuxServer zero byte limit was not preserved");
    twfRequireEqualU32(ts->detached_child_limit, 9, "MuxServer explicit child limit was not preserved");
    twfRequireEqualU32(
        ts->child_buffer_resume_threshold, 1000, "MuxServer child resume threshold was not capped to its buffer limit");
    muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"detached-child-limit\":-1}");
    twfRequire(settings != NULL, "failed to create invalid MuxServer settings");
    node.node_settings_json = settings;
    twfRequire(muxserverTunnelCreate(&node) == NULL, "negative detached MuxServer child limit was accepted");
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"child-buffer-resume-threshold\":0}");
    twfRequire(settings != NULL, "failed to create invalid MuxServer resume-threshold settings");
    node.node_settings_json = settings;
    twfRequire(muxserverTunnelCreate(&node) == NULL, "zero MuxServer child resume threshold was accepted");
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"max-children\":11,\"max-live-children\":12,"
                           "\"memory-fallback-max-live-children\":7,\"memory-high-watermark-percent\":90,"
                           "\"memory-low-watermark-percent\":70,\"memory-reserve\":0,"
                           "\"initial-child-idle-timeout-ms\":20,\"active-child-idle-timeout-ms\":30}");
    twfRequire(settings != NULL, "failed to create explicit MuxServer admission settings");
    node.node_settings_json = settings;
    mux                     = muxserverTunnelCreate(&node);
    twfRequire(mux != NULL, "valid explicit MuxServer admission settings were rejected");
    ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->max_children, 11, "MuxServer max-children override was not preserved");
    twfRequireEqualU32(ts->max_live_children, 12, "MuxServer max-live-children override was not preserved");
    twfRequireEqualU32(
        ts->memory_fallback_max_live_children, 7, "MuxServer fallback ceiling override was not preserved");
    twfRequireEqualU32(ts->memory_reserve, 0, "MuxServer zero memory reserve was not preserved");
    muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);

    static const struct
    {
        const char *json;
        uint32_t    hard_limit;
        uint32_t    parent_limit;
        uint32_t    fallback_limit;
    } valid_admission_settings[] = {
        {"{\"max-live-children\":0}", 0, 10000, 60000},
        {"{\"max-children\":262145,\"memory-fallback-max-live-children\":262146}", 0, 262145, 262146},
        {"{\"max-live-children\":0,\"max-children\":262145,\"memory-fallback-max-live-children\":262146}",
         0,
         262145,
         262146},
        {"{\"max-live-children\":11,\"max-children\":11,\"memory-fallback-max-live-children\":11}", 11, 11, 11},
    };
    for (size_t i = 0; i < ARRAY_SIZE(valid_admission_settings); ++i)
    {
        settings = cJSON_Parse(valid_admission_settings[i].json);
        twfRequire(settings != NULL, "failed to create valid MuxServer aggregate limit settings");
        node.node_settings_json = settings;
        mux                     = muxserverTunnelCreate(&node);
        twfRequire(mux != NULL, "valid unlimited or finite MuxServer admission settings were rejected");
        ts = tunnelGetState(mux);
        twfRequireEqualU32(ts->max_live_children,
                           valid_admission_settings[i].hard_limit,
                           "MuxServer aggregate limit setting was not preserved");
        twfRequireEqualU32(ts->max_children,
                           valid_admission_settings[i].parent_limit,
                           "MuxServer per-parent limit changed with the aggregate limit");
        twfRequireEqualU32(ts->memory_fallback_max_live_children,
                           valid_admission_settings[i].fallback_limit,
                           "MuxServer fallback limit changed with the aggregate limit");
        muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
        cJSON_Delete(settings);
    }

    static const char *const invalid_admission_settings[] = {
        "{\"max-children\":0}",
        "{\"max-children\":11,\"max-live-children\":10}",
        "{\"max-children\":10,\"max-live-children\":10,\"memory-fallback-max-live-children\":11}",
        "{\"max-live-children\":-1}",
        "{\"max-live-children\":1.5}",
        "{\"max-live-children\":true}",
        "{\"max-live-children\":null}",
        "{\"max-live-children\":\"0\"}",
        "{\"max-live-children\":2147483648}",
        "{\"max-live-children\":0,\"memory-fallback-max-live-children\":0}",
        "{\"memory-high-watermark-percent\":75,\"memory-low-watermark-percent\":75}",
        "{\"memory-high-watermark-percent\":99,\"memory-low-watermark-percent\":100}",
        "{\"initial-child-idle-timeout-ms\":20,\"active-child-idle-timeout-ms\":19}",
        "{\"memory-reserve\":-1}",
        "{\"max-children\":1.5}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_admission_settings); ++i)
    {
        settings = cJSON_Parse(invalid_admission_settings[i]);
        twfRequire(settings != NULL, "failed to create invalid MuxServer admission settings");
        node.node_settings_json = settings;
        twfRequire(muxserverTunnelCreate(&node) == NULL, "invalid MuxServer admission relationship was accepted");
        cJSON_Delete(settings);
    }

    const char *booleans[] = {"true", "false", "0", "1", "null", "\"false\""};
    for (size_t i = 0; i < ARRAY_SIZE(booleans); ++i)
    {
        char json[64];
        snprintf(json, sizeof(json), "{\"keepalive\":%s}", booleans[i]);
        settings                = cJSON_Parse(json);
        node.node_settings_json = settings;
        mux                     = muxserverTunnelCreate(&node);
        twfRequire((mux != NULL) == (i < 2), "invalid server keepalive switch acceptance");
        if (mux != NULL)
        {
            ts = tunnelGetState(mux);
            twfRequire(ts->keepalive == (i == 0), "server keepalive switch not honored");
            muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
        }
        cJSON_Delete(settings);
    }

    GSTATE.ram_profile = previous_ram_profile;
}

static uint32_t pooled_frame_count;
static void     pooledFrameSink(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    twfRequire(sbufGetLength(buf) == 4097, "pooled queue lost frame boundary");
    const uint8_t *p = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < 4097; ++i)
        twfRequire(p[i] == (uint8_t) (pooled_frame_count + i), "pooled queue changed FIFO bytes");
    ++pooled_frame_count;
    lineReuseBuffer(l, buf);
}

static void casePooledRetainedFrames(bool separate)
{
    twfSetCase("48 x 4097-byte frames retain pooled medium allocations with the large-buffer pool");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, LARGE_BUFFER_SIZE_RAM_HIGH);
    muxserver_lstate_t *child = lineGetState(fixture.child_l, fixture.mux);
    child->paused             = true;

    fixture.next->fnPayloadU = pooledFrameSink;
    pooled_frame_count       = 0;
    sbuf_t *batch            = NULL;
    for (uint32_t i = 0; i < 48; ++i)
    {
        if (! batch)
        {
            // The coalesced 48-frame input exceeds the configured large pool tier.
            const uint32_t length = separate ? 4097 + kMuxFrameLength : 48 * (4097 + kMuxFrameLength);
            batch = bufferpoolGetBestFit(fixture.env.pool, max(g_pool_size, length), kMuxFrameLength * 2);
        }
        const uint32_t offset = sbufGetLength(batch);
        uint8_t       *p      = sbufGetMutablePtr(batch) + offset;
        writeFrameHeader(p, 4097, kMuxFlagData, kTestChildCid);
        for (uint32_t j = 0; j < 4097; ++j)
            p[kMuxFrameLength + j] = (uint8_t) (i + j);
        sbufSetLength(batch, offset + kMuxFrameLength + 4097);
        if (separate || i == 47)
        {
            muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, batch);
            batch = NULL;
        }
    }
    twfRequire(lineIsAlive(fixture.child_l) && child->l != NULL, "pooled queue closed a valid child");
    twfRequire(bufferqueueGetEntryCount(&child->pending_child_data) == 48, "pooled queue lost frames");
    twfRequire(bufferqueueGetCharge(&child->pending_child_data) < 48 * (MEDIUM_BUFFER_SIZE_RAM_HIGH + 512),
               "paused queue did not replace large receive allocations with pooled storage");
    twfRequire(pooled_frame_count == 0, "pooled queue crossed Pause");
    muxserverTunnelDownStreamResume(fixture.mux, fixture.child_l);
    twfRequire(pooled_frame_count == 48 && bufferqueueGetCharge(&child->pending_child_data) == 0,
               "pooled queue did not drain");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static sbuf_t *expected_forwarded_buffer;
static void    directFrameSink(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    twfRequire(buf == expected_forwarded_buffer, "unpaused delivery replaced the original receive allocation");
    twfRequire(sbufGetLength(buf) == 4097, "unpaused delivery changed frame length");
    for (uint32_t i = 0; i < 4097; ++i)
        twfRequire(((const uint8_t *) sbufGetRawPtr(buf))[i] == patternByte(i),
                   "unpaused delivery changed payload bytes");
    expected_forwarded_buffer = NULL;
    lineReuseBuffer(l, buf);
}

static void caseUnpausedFrameKeepsReceiveAllocation(void)
{
    twfSetCase("an unpaused child receives the whole frame without a retention copy");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 1);
    fixture.next->fnPayloadU = directFrameSink;
    sbuf_t  *buf             = bufferpoolGetLargeBuffer(fixture.env.pool);
    uint8_t *raw             = sbufGetMutablePtr(buf);
    writeFrameHeader(raw, 4097, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < 4097; ++i)
        raw[kMuxFrameLength + i] = patternByte(i);
    sbufSetLength(buf, kMuxFrameLength + 4097);
    expected_forwarded_buffer = buf;
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, buf);
    twfRequire(expected_forwarded_buffer == NULL, "unpaused frame was held instead of forwarded");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static void caseFragmentedPausedFrameKeepsCarrierRemainder(void)
{
    twfSetCase("paused child keeps an incomplete frame in the parser and drains it on Resume before it ends");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 14097);
    muxserver_lstate_t *child  = lineGetState(fixture.child_l, fixture.mux);
    muxserver_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    child->paused              = true;
    const uint32_t first_bytes = 17;
    const uint32_t frame_bytes = kMuxFrameLength + 4097;
    const uint32_t trailing    = kMuxFrameLength + 10000;
    sbuf_t        *first       = bufferpoolGetLargeBuffer(fixture.env.pool);
    uint8_t       *raw         = sbufGetMutablePtr(first);
    writeFrameHeader(raw, 4097, kMuxFlagData, kTestChildCid);
    for (uint32_t j = 0; j < 4097; ++j)
        raw[kMuxFrameLength + j] = (uint8_t) j;
    sbuf_t  *second     = bufferpoolGetLargeBuffer(fixture.env.pool);
    uint8_t *second_raw = sbufGetMutablePtr(second);
    memoryCopyLarge(second_raw, raw + first_bytes, frame_bytes - first_bytes);
    writeFrameHeader(second_raw + frame_bytes - first_bytes, kMuxMaxDataFrameLength, kMuxFlagData, kTestChildCid);
    memorySet(second_raw + frame_bytes - first_bytes + kMuxFrameLength, 'x', 10000);
    sbufSetLength(first, first_bytes);
    sbufSetLength(second, frame_bytes - first_bytes + trailing);
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, first);
    twfRequire(bufferqueueGetEntryCount(&child->pending_child_data) == 0 &&
                   splicestreamBodyBytes(parent->parent_state->read_stream) == first_bytes - kMuxFrameLength,
               "incomplete DATA body left the parser for the paused child queue");
    muxserverTunnelUpStreamPayload(fixture.mux, fixture.parent_l, second);
    twfRequire(fixture.trace.next_payload == 0 && bufferqueueGetEntryCount(&child->pending_child_data) == 1 &&
                   bufferqueueGetLength(&child->pending_child_data) == 4097,
               "completed frame crossed Pause or was not retained as one entry");
    twfRequire(splicestreamBodyBytes(parent->parent_state->read_stream) == 10000,
               "incomplete DATA for the paused child left the parser");
    muxserverTunnelDownStreamResume(fixture.mux, fixture.child_l);
    twfRequire(fixture.trace.next_payload_bytes == 14097 && bufferqueueGetCharge(&child->pending_child_data) == 0 &&
                   splicestreamBodyBytes(parent->parent_state->read_stream) == 0,
               "Resume did not drain retained and kept bytes before frame completion");
    for (uint32_t i = 0; i < 14097; ++i)
        twfRequire(fixture.capture[i] == (i < 4097 ? (uint8_t) i : 'x'), "fragment drain changed FIFO bytes");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

#include "mux_parent_output_cases.h"

static void caseKeepaliveReply(bool enabled, bool paused)
{
    twfSetCase("parent Ping replies are optional, fragmented, CID-independent, and obey output Pause");
    muxserver_fixture_t f;
    fixtureSetup(&f, 128);
    muxserver_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = enabled;
    if (paused)
        muxserverTunnelUpStreamPause(f.mux, f.parent_l);
    const uint32_t tokens[] = {kTestChildCid, UINT32_MAX, 0};
    for (size_t i = 0; i < ARRAY_SIZE(tokens); ++i)
    {
        mux_wire_header_t header;
        muxSetMuxFrameHeader(&header, 0, tokens[i], kMuxFlagPing);
        for (unsigned part = 0; part < 2; ++part)
        {
            sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
            sbufSetLength(buf, 4);
            sbufWrite(buf, header.bytes + part * 4, 4);
            muxserverTunnelUpStreamPayload(f.mux, f.parent_l, buf);
        }
    }
    twfRequire(f.trace.next_payload == 0 && f.trace.next_init == 0, "parent Ping reached a child");
    if (paused)
    {
        twfRequire(f.trace.capture_len == 0, "Pong replies escaped Pause");
        muxserverTunnelUpStreamResume(f.mux, f.parent_l);
    }
    frame_view_t frames[3];
    twfRequireEqualU32(parseFrames(f.capture, f.trace.capture_len, frames, 3),
                       enabled ? 3 : 0,
                       "server keepalive switch did not control replies");
    if (enabled)
        for (unsigned i = 0; i < 3; ++i)
            twfRequire(frames[i].flags == kMuxFlagPong && frames[i].length == 0 && frames[i].cid == tokens[i],
                       "Pong did not echo its exact token in FIFO order");
    fixtureTeardown(&f);
}

static tunnel_t *keepalive_reply_mux;

static void keepaliveReplyFinishesParent(tunnel_t *prev, line_t *parent, sbuf_t *buf)
{
    twfPrevPayload(prev, parent, buf);
    muxserverTunnelUpStreamFinish(keepalive_reply_mux, parent);
}

static void caseKeepaliveTerminalReply(bool malformed)
{
    twfSetCase("Ping protocol error and reentrant Pong Finish settle parent and owned children");
    muxserver_fixture_t f;
    fixtureSetup(&f, 16);
    ((muxserver_tstate_t *) tunnelGetState(f.mux))->keepalive = true;
    keepalive_reply_mux                                       = f.mux;
    if (! malformed)
        f.prev->fnPayloadD = keepaliveReplyFinishesParent;
    sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(buf, kMuxFrameLength + (malformed ? 1U : 0U));
    writeFrameHeader(sbufGetMutablePtr(buf), malformed ? 1U : 0U, kMuxFlagPing, kTestChildCid);
    if (malformed)
        sbufGetMutablePtr(buf)[kMuxFrameLength] = 0;
    lineRef(f.child_l);
    muxserverTunnelUpStreamPayload(f.mux, f.parent_l, buf);
    twfRequire(! lineIsAlive(f.child_l), "terminal Ping retained owned child");
    twfRequireEqualU32(f.trace.prev_finish, malformed ? 1 : 0, "Pong callback reflected Finish to its sender");
    twfRequireLineStateZeroed(f.parent_l, f.mux, "terminal Ping retained parent state");
    twfRequireOwnedLineReclaimed(f.child_l, "terminal Ping child cleanup");
    f.child_l = NULL;
    fixtureTeardown(&f);
}

int main(void)
{
    caseKeepaliveTerminalReply(false);
    caseKeepaliveTerminalReply(true);
    caseKeepaliveReply(true, false);
    caseKeepaliveReply(true, true);
    caseKeepaliveReply(false, false);
    caseKeepaliveReply(false, true);
    runParentOutputCases();
    caseFragmentedPausedFrameKeepsCarrierRemainder();
    caseUnpausedFrameKeepsReceiveAllocation();
    casePooledRetainedFrames(false);
    casePooledRetainedFrames(true);
    caseDownstreamFraming(kMuxMaxDataFrameLength, 1, "a payload exactly at the per-frame limit stays one frame");
    caseDownstreamFraming(kMuxMaxDataFrameLength + 1U, 2, "a payload one byte over the limit becomes two frames");
    caseDownstreamFraming((3U * kMuxMaxDataFrameLength) - 5U, 3, "a payload spanning three frames is fragmented");

    caseCoalescedDataStream(false, false);
    caseCoalescedDataStream(true, false);
    caseCoalescedDataStream(true, true);
    caseDownstreamFraming(0, 1, "an empty child payload produces one Data frame");
    caseLargeCompleteBatchIsDrained();
    caseParsedTinyFrameUsesAllocationCharge(1, "MuxServer charges parsed one-byte Data and closes at the charge limit");
    caseParsedTinyFrameTransfersToDetachedAccounting();
    caseQueueLimitClosesOnlyServerChild();
    caseConfiguredResumeThresholdControlsFlowResume();
    casePerParentAdmissionRejectsWithClose(false);
    casePerParentAdmissionRejectsWithClose(true);
    caseDuplicateOpenClosesParent();
    caseChildIdlePromotionAndImmediateRemoval();
    casePeerCloseDropsLateFramesAndKeepsSiblingProgress();
    caseDetachedConfiguration();

    printf("muxserver_frame_encoding_test: all cases passed\n");
    return 0;
}
