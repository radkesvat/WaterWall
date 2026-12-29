/*
 * Covers: muxserver frame encoding; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseDownstreamFraming, caseArrivalBudget, caseSerialGates,
 * caseSerialThreshold and the shared delivery and writer cases.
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

#include "net/tunnel_flow_advanced.h"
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

#include "mux_frame_fixture.h"

static void fixtureSetup(muxserver_fixture_t *fixture, uint32_t capture_capacity)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, g_pool_size, g_small_size, kMuxFrameLength * 2);

    fixture->capture = memoryAllocate(capture_capacity);
    twfRequire(fixture->capture != NULL, "failed to allocate the neighbour capture buffer");
    fixture->trace.capture          = fixture->capture;
    fixture->trace.capture_capacity = capture_capacity;

    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    twfRequire(fixture->mux != NULL, "failed to create the MuxServer tunnel");


    muxserver_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});

    frameStart(fixture, kTestChildCid);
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

    tunnelPrevDownstreamPayload(fixture.next, fixture.child_l, makePatternPayload(&fixture, payload_length));
    muxTestSettle();

    frame_view_t frames[kTestMaxFrames];
    uint32_t     frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, kTestMaxFrames);

    twfRequireEqualU32(frame_count, expected_frames, "the payload produced the wrong frame count");
    requireReassembledPattern(frames, frame_count, payload_length);

    // A second payload must produce the same framing; MuxServer never emits an Open frame.
    fixture.trace.capture_len = 0;
    tunnelPrevDownstreamPayload(fixture.next, fixture.child_l, makePatternPayload(&fixture, payload_length));
    muxTestSettle();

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
    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, batch);
    muxTestSettle();

    twfRequire(lineIsAlive(fixture.parent_l), "the parent line was closed by a batch of complete frames");
    twfRequireEqualU32(fixture.trace.next_payload, kBatchFrames + 1U, "not every complete frame reached the child");
    twfRequireEqualU32(fixture.trace.next_payload_bytes, produced + 3U, "the drained frames lost bytes");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a child was finished while draining legal frames");

    for (uint32_t i = 0; i < produced; ++i)
    {
        twfRequire(fixture.capture[i] == patternByte(i), "the drained frames arrived out of order");
    }

    muxserver_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "partial DATA body was retained instead of delivered immediately");
    sbuf_t *tail = bufferpoolGetSmallBuffer(fixture.env.pool);
    memset(sbufGetMutablePtr(tail), 0x5a, 14);
    sbufSetLength(tail, 14);
    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, tail);
    twfRequire(fixture.trace.next_payload == kBatchFrames + 2U &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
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
    return frameChild(fixture, parent_ls->l, cid, false);
}

static void destroyServerSibling(muxserver_fixture_t *fixture, line_t *child_l)
{
    closeFrameEndpoint(fixture->next, child_l);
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
    if (paused)
    {
        fixture.prev->fnPayloadD = frameConsumeControl;
        frameBlock(&fixture, fixture.child_l);
    }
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
        tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, input);
        if (i < 2)
            twfRequire(fixture.trace.next_payload == 0, "incomplete header reached a child");
    }
    twfRequire(tunnelInputBytes(parent_ls->t, parent_ls->l, kReceiveUp) == 0, "complete input remained retained");
    if (paused)
    {
        twfRequire(fixture.trace.next_payload == 0, "DATA crossed a child gate");
        twfRequire(frameCost(child_ls->l).bytes == payload_bytes, "paused child changed stream bytes");
        twfRequire(empty_only ? frameQueued(child_ls->l) == 0 : frameQueued(child_ls->l) > 0,
                   "empty DATA retained a queue entry or nonempty DATA was lost");
        twfRequire(empty_only ? frameCost(child_ls->l).charge == 0 : frameCost(child_ls->l).charge > 0,
                   "child retention charge does not match stored data");
        frameUnblock(&fixture, fixture.child_l);
    }
    muxTestSettle();
    twfRequire(fixture.trace.next_payload_bytes == payload_bytes, "DATA delivery changed byte count");
    if (empty_only)
        twfRequire(fixture.trace.next_payload == 0, "empty DATA produced a Payload notification");
    else
        for (uint32_t i = 0; i < payload_bytes; ++i)
            twfRequire(fixture.capture[i] == (i < 3 ? 0xA1 : 0xA3), "coalescing changed stream order or bytes");
    twfRequire(frameQueued(child_ls->l) == 0 && frameCost(child_ls->l).charge == 0 &&
                   muxChildQueueUsage(parent_ls->parent_state).charge == 0,
               "drain retained child entries or allocation charges");
    fixtureTeardown(&fixture);
}

static void casePerParentAdmissionRejectsWithClose(bool blocked)
{
    twfSetCase("MuxServer per-parent admission limit rejects one fresh cid without closing siblings");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, (3U * kMuxFrameLength) + 1U);
    muxserver_tstate_t *ts = tunnelGetState(fixture.mux);
    ts->limits.max_children = 1;

    if (blocked)
        tunnelHoldPressure(fixture.prev, fixture.parent_l, false);

    const mux_cid_t rejected_cid = kTestChildCid + 100U;
    sbuf_t         *open         = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(open, kMuxFrameLength);
    writeFrameHeader(sbufGetMutablePtr(open), 0, kMuxFlagOpen, rejected_cid);
    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, open);

    if (blocked)
    {
        twfRequire(fixture.trace.prev_payload == 0, "rejected Open reply bypassed Pause");
        tunnelReleaseInput(fixture.prev, fixture.parent_l, false);
        muxTestSettle();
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

    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, open);
    twfRequire(! lineIsAlive(fixture.child_l), "duplicate Open left the owned child alive");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "duplicate Open did not close the parent toward its owner");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "duplicate Open did not finish the admitted child");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "duplicate Open retained parent MUX state");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "duplicate Open retained child MUX state");
    twfRequireEqualU32(twfLineRefCount(fixture.child_l), 1, "MuxServer duplicate Open child cleanup");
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
    twfRequire(muxserverArmChildIdle(fixture.mux, child_ls), "failed to register child idle timeout");

    const uint64_t initial_deadline = child_ls->child_idle_item->expire_at_ms;
    sbuf_t        *empty            = bufferpoolGetLargeBuffer(fixture.env.pool);
    tunnelPrevDownstreamPayload(fixture.next, fixture.child_l, empty);
    twfRequire(! child_ls->child_has_payload_activity && child_ls->child_idle_item->expire_at_ms == initial_deadline,
               "zero-length Data promoted or refreshed the child idle timeout");

    sbuf_t *payload = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0x42;
    tunnelPrevDownstreamPayload(fixture.next, fixture.child_l, payload);
    twfRequire(child_ls->child_has_payload_activity && child_ls->child_idle_item->expire_at_ms > initial_deadline,
               "nonempty payload did not promote the child to the active idle timeout");

    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    twfRequireEqualU32((uint32_t) localidletableGetItemCount(table), 1, "armed child idle item is absent");
    closeFrameEndpoint(fixture.next, fixture.child_l);
    twfRequire(! lineIsAlive(fixture.child_l), "explicit child Finish left the owned child alive");
    twfRequireEqualU32(
        (uint32_t) localidletableGetItemCount(table), 0, "explicit close retained the long active timer item");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "explicit close retained the aggregate child reservation");
    twfRequireEqualU32(twfLineRefCount(fixture.child_l), 1, "MuxServer explicit close timer cleanup");
    fixture.child_l = NULL;

    destroyFixtureChildIdleTable(&fixture);
    fixtureTeardown(&fixture);
}

static void caseDetachedConfiguration(void)
{
    twfSetCase("MuxServer validates explicit settings and detached backlog limits");
    const uint32_t previous_ram_profile = GSTATE.ram_profile;
    node_t         node                 = {0};

    GSTATE.ram_profile = kRamProfileL2Memory;
    cJSON *settings    = cJSON_Parse("{\"child-buffer-limit\":1000,\"child-buffer-resume-threshold\":2000,"
                                     "\"detached-buffer-limit\":0,\"detached-child-limit\":9}");
    twfRequire(settings != NULL, "failed to create explicit MuxServer settings");
    node.node_settings_json = settings;
    tunnel_t *mux           = muxserverTunnelCreate(&node);
    twfRequire(mux != NULL, "explicit detached MuxServer settings were rejected");
    muxserver_tstate_t *ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->limits.detached_buffer_limit, 0, "MuxServer zero byte limit was not preserved");
    twfRequireEqualU32(ts->limits.detached_child_limit, 9, "MuxServer explicit child limit was not preserved");
    twfRequireEqualU32(ts->limits.child_buffer_resume_threshold,
                       1000,
                       "MuxServer child resume threshold was not capped to its buffer limit");
    muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"detached-child-limit\":-1}");
    twfRequire(settings != NULL, "failed to create invalid MuxServer settings");
    node.node_settings_json = settings;
    twfRequire(muxserverTunnelCreate(&node) == NULL, "negative detached MuxServer child limit was accepted");
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"child-buffer-resume-threshold\":0}");
    twfRequire(settings != NULL, "failed to create zero MuxServer resume-threshold settings");
    node.node_settings_json = settings;
    mux                     = muxserverTunnelCreate(&node);
    twfRequire(mux != NULL, "zero Reactive MuxServer child resume threshold was rejected");
    ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->limits.child_buffer_resume_threshold, 0, "zero threshold became a byte threshold");
    muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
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
    twfRequireEqualU32(ts->limits.max_children, 11, "MuxServer max-children override was not preserved");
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
        twfRequireEqualU32(ts->limits.max_children,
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
static input_result_t pooledFrameSink(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(sbufGetLength(buf) == 4097, "pooled queue lost frame boundary");
    const uint8_t *p = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < 4097; ++i)
        twfRequire(p[i] == (uint8_t) (pooled_frame_count + i), "pooled queue changed FIFO bytes");
    ++pooled_frame_count;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void casePooledRetainedFrames(bool separate)
{
    twfSetCase("48 x 4097-byte frames retain pooled medium allocations with the large-buffer pool");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, LARGE_BUFFER_SIZE_RAM_HIGH);
    muxserver_lstate_t *child = lineGetState(fixture.child_l, fixture.mux);
    frameBlock(&fixture, fixture.child_l);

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
            tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, batch);
            batch = NULL;
        }
    }
    twfRequire(lineIsAlive(fixture.child_l) && child->l != NULL, "pooled queue closed a valid child");
    twfRequire(frameQueued(child->l) == 48, "pooled queue lost frames");
    twfRequire(frameCost(child->l).charge < 48 * (MEDIUM_BUFFER_SIZE_RAM_HIGH + 512 + tunnelQueuedEventSize()),
               "paused queue did not replace large receive allocations with pooled storage");
    twfRequire(pooled_frame_count == 0, "pooled queue crossed a receiver gate");
    frameUnblock(&fixture, fixture.child_l);
    muxTestSettle();
    twfRequire(pooled_frame_count == 48 && frameCost(child->l).charge == 0, "pooled queue did not drain");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static sbuf_t *expected_forwarded_buffer;
static input_result_t directFrameSink(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(buf == expected_forwarded_buffer, "unpaused delivery replaced the original receive allocation");
    twfRequire(sbufGetLength(buf) == 4097, "unpaused delivery changed frame length");
    for (uint32_t i = 0; i < 4097; ++i)
        twfRequire(((const uint8_t *) sbufGetRawPtr(buf))[i] == patternByte(i),
                   "unpaused delivery changed payload bytes");
    expected_forwarded_buffer = NULL;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void caseUnpausedFrameKeepsReceiveAllocation(void)
{
    twfSetCase("an optimal allocation survives a healthy queued handoff unchanged");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 1);
    fixture.next->fnPayloadU = directFrameSink;
    sbuf_t  *buf             = bufferpoolGetMediumBuffer(fixture.env.pool);
    uint8_t *raw             = sbufGetMutablePtr(buf);
    writeFrameHeader(raw, 4097, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < 4097; ++i)
        raw[kMuxFrameLength + i] = patternByte(i);
    sbufSetLength(buf, kMuxFrameLength + 4097);
    expected_forwarded_buffer = buf;
    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, buf);
    twfRequire(expected_forwarded_buffer == NULL, "unpaused frame was held instead of forwarded");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static void caseFragmentedPausedFrameKeepsCarrierRemainder(void)
{
    twfSetCase("blocked child keeps an incomplete frame in the parser and drains it on Unblock before it ends");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxserver_fixture_t fixture;
    fixtureSetup(&fixture, 14097);
    muxserver_lstate_t *child  = lineGetState(fixture.child_l, fixture.mux);
    muxserver_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    fixture.prev->fnPayloadD   = frameConsumeControl;
    tunnelHoldInput(fixture.next, fixture.child_l, true);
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
    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, first);
    twfRequire(frameQueued(child->l) == 0 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == first_bytes - kMuxFrameLength,
               "incomplete DATA body left the parser for the blocked child queue");
    tunnelNextUpstreamPayload(fixture.prev, fixture.parent_l, second);
    twfRequire(fixture.trace.next_payload == 0 && frameQueued(child->l) == 1 && frameCost(child->l).bytes == 4097,
               "completed frame crossed Block or was not retained as one entry");
    twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 10000,
               "incomplete DATA for the blocked child left the parser");
    tunnelReleaseInput(fixture.next, fixture.child_l, true);
    muxTestSettle();
    twfRequire(fixture.trace.next_payload_bytes == 14097 && frameCost(child->l).charge == 0 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "Unblock did not drain retained and kept bytes before frame completion");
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
    ((muxserver_lstate_t *) lineGetState(f.parent_l, f.mux))->parent_state->keepalive = enabled;
    if (paused)
        tunnelHoldPressure(f.prev, f.parent_l, false);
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
            tunnelNextUpstreamPayload(f.prev, f.parent_l, buf);
        }
    }
    twfRequire(f.trace.next_payload == 0 && f.trace.next_init == 0, "parent Ping reached a child");
    if (paused)
    {
        twfRequire(f.trace.capture_len == 0, "Pong replies escaped Pause");
        tunnelReleaseInput(f.prev, f.parent_l, false);
        muxTestSettle();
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

static input_result_t keepaliveReplyFinishesParent(tunnel_t *prev, line_t *parent, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, parent, buf);
    tunnelCloseFrom(prev, parent);
    return kInputReady;
}

static void caseKeepaliveTerminalReply(bool malformed)
{
    twfSetCase("Ping protocol error and reentrant Pong Finish settle parent and owned children");
    muxserver_fixture_t f;
    fixtureSetup(&f, 16);
    ((muxserver_lstate_t *) lineGetState(f.parent_l, f.mux))->parent_state->keepalive = true;
    if (! malformed)
        f.prev->fnPayloadD = keepaliveReplyFinishesParent;
    sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(buf, kMuxFrameLength + (malformed ? 1U : 0U));
    writeFrameHeader(sbufGetMutablePtr(buf), malformed ? 1U : 0U, kMuxFlagPing, kTestChildCid);
    if (malformed)
        sbufGetMutablePtr(buf)[kMuxFrameLength] = 0;
    tunnelNextUpstreamPayload(f.prev, f.parent_l, buf);
    twfRequire(! lineIsAlive(f.child_l), "terminal Ping retained owned child");
    twfRequire(! lineIsAlive(f.parent_l) && f.parent_l->aborting == malformed && ! f.trace.prev_finish,
               "Pong callback reflected Finish or a protocol error reported success");
    twfRequireLineStateZeroed(f.parent_l, f.mux, "terminal Ping retained parent state");
    twfRequireEqualU32(twfLineRefCount(f.child_l), 1, "terminal Ping child cleanup");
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
    casePerParentAdmissionRejectsWithClose(false);
    casePerParentAdmissionRejectsWithClose(true);
    caseDuplicateOpenClosesParent();
    caseChildIdlePromotionAndImmediateRemoval();
    caseDetachedConfiguration();

    printf("muxserver_frame_encoding_test: all cases passed\n");
    return 0;
}
