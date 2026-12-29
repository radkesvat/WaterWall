/*
 * Covers: muxclient frame encoding; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseUpstreamFraming, caseBorrowedTransfer, caseDeferredEmptyPair,
 * caseArrivalBudget, caseSerialGates and the shared delivery and writer cases.
 * CTest: waterwall.muxclient_frame_encoding_test_unit
 * Organization: Client parent/child admission, reentrant pressure and detached accounting use one
 * ownership fixture and node seam. Server cases and common wire parsing are compiled separately.
 */
/*
 * MuxClient payload framing.
 *
 * An sbuf_t is not limited to one MUX frame: sbufReserveSpace() can legitimately hand MuxClient a much
 * larger payload. That is valid data, so it is fragmented into consecutive DATA frames instead of being treated
 * as corruption. This test pins the wire result of both the single-frame path and the fragmented path, the
 * exactly-once Open frame, and the receive-side rule that a batch of complete frames is drained rather than
 * judged an overflow.
 */
#include "MuxClient/structure.h"

#include "test_assert.h"

#define requireEqualCharge(actual, expected, message)                                                                  \
    TEST_EQUAL_SIZE(TEST_FAILURE_QUICK_EXIT, actual, expected, message)

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "net/tunnel_flow_advanced.h"

enum
{
    kTestLargeBufferSize = 2u * 1024u * 1024u,
    kTestChildCid        = 7,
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

// Deterministic filler so a reordered or dropped fragment is visible byte for byte.
static uint8_t patternByte(uint32_t index)
{
    return (uint8_t) ((index * 31U + 17U) & 0xFFU);
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

#define MUX_OUTPUT_CLIENT
#include "mux_frame_fixture.h"

static void fixtureSetup(muxclient_fixture_t *fixture, uint32_t capture_capacity)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, g_pool_size, g_small_size, kMuxFrameLength * 2);

    fixture->capture = memoryAllocate(capture_capacity);
    twfRequire(fixture->capture != NULL, "failed to allocate the neighbour capture buffer");
    fixture->trace.capture          = fixture->capture;
    fixture->trace.capture_capacity = capture_capacity;

    // One inline owner-worker state slot.
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxclient_tstate_t) + sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));
    twfRequire(fixture->mux != NULL, "failed to create the MuxClient tunnel");


    muxclient_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->concurrency_mode              = kConcurrencyModeCounter;
    ts->concurrency_capacity          = 1024;
    ts->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_loss_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});

    frameStart(fixture, kTestChildCid);
}

static sbuf_t *makePatternPayload(muxclient_fixture_t *fixture, uint32_t length)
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


static void requireReassembledPattern(const frame_view_t *frames, uint32_t frame_count, uint32_t first_data_frame,
                                      uint32_t expected_length)
{
    uint32_t consumed = 0;
    for (uint32_t i = first_data_frame; i < frame_count; ++i)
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

static void caseUpstreamFraming(uint32_t payload_length, uint32_t expected_data_frames, const char *case_name)
{
    twfSetCase(case_name);

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, payload_length + (kTestMaxFrames * kMuxFrameLength));

    // first payload of this child: exactly one Open frame, then every Data fragment
    tunnelNextUpstreamPayload(fixture.prev, fixture.child_l, makePatternPayload(&fixture, payload_length));
    muxTestSettle();

    frame_view_t frames[kTestMaxFrames];
    uint32_t     frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, kTestMaxFrames);

    twfRequireEqualU32(frame_count, expected_data_frames + 1U, "the first payload produced the wrong frame count");
    twfRequireEqualU32(frames[0].flags, kMuxFlagOpen, "the first frame of a new child is not an Open frame");
    twfRequireEqualU32(frames[0].length, 0, "the Open frame is not zero length");
    twfRequireEqualU32(frames[0].cid, kTestChildCid, "the Open frame carries the wrong connection id");
    requireReassembledPattern(frames, frame_count, 1, payload_length);

    // second payload of the same child: no second Open frame
    fixture.trace.capture_len = 0;
    tunnelNextUpstreamPayload(fixture.prev, fixture.child_l, makePatternPayload(&fixture, payload_length));
    muxTestSettle();

    frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, kTestMaxFrames);
    twfRequireEqualU32(frame_count, expected_data_frames, "the second payload produced the wrong frame count");
    for (uint32_t i = 0; i < frame_count; ++i)
    {
        twfRequire(frames[i].flags != kMuxFlagOpen, "a second Open frame was emitted for the same child");
    }
    requireReassembledPattern(frames, frame_count, 0, payload_length);

    fixtureTeardown(&fixture);
}

/*
 * A single downstream batch may legally carry far more than the read-stream limit, as long as every byte belongs
 * to a complete frame. The parser has to drain it instead of tearing the parent connection down.
 */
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

    muxclient_fixture_t fixture;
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, batch);
    muxTestSettle();

    twfRequire(lineIsAlive(fixture.parent_l), "the parent line was closed by a batch of complete frames");
    twfRequireEqualU32(fixture.trace.prev_payload, kBatchFrames + 1U, "not every complete frame reached the child");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, produced + 3U, "the drained frames lost bytes");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "a child was finished while draining legal frames");

    for (uint32_t i = 0; i < produced; ++i)
    {
        twfRequire(fixture.capture[i] == patternByte(i), "the drained frames arrived out of order");
    }

    muxclient_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "partial DATA body was retained instead of delivered immediately");
    sbuf_t *tail = bufferpoolGetSmallBuffer(fixture.env.pool);
    memset(sbufGetMutablePtr(tail), 0x5a, 14);
    sbufSetLength(tail, 14);
    tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, tail);
    twfRequire(fixture.trace.prev_payload == kBatchFrames + 2U &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "partial frame after a large complete batch lost its remaining bytes");
    for (uint32_t i = produced; i < produced + 17U; ++i)
        twfRequire(fixture.capture[i] == 0x5a, "partial-frame body after batch changed");
    fixtureTeardown(&fixture);
}

/*
 * A parent that dies re-entrantly while a child payload is being forwarded must not be touched again.
 */
static line_t *g_reentrant_victim_parent = NULL;

static input_result_t killParentOnPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t      *buf   = inputTake(input);
    twf_trace_t *trace = twfTrace(t);
    ++trace->next_payload;
    trace->next_payload_bytes += sbufGetLength(buf);
    lineReuseBuffer(l, buf);

    twfRequire(g_reentrant_victim_parent == l, "wrong carrier in close callback");
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void caseReentrantParentCloseReturnsImmediately(void)
{
    twfSetCase("a re-entrant parent close stops the upstream payload path");

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 4096);

    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);

    g_reentrant_victim_parent = fixture.parent_l;
    fixture.next->fnPayloadU  = killParentOnPayload;

    tunnelNextUpstreamPayload(fixture.prev, fixture.child_l, makePatternPayload(&fixture, 32));

    g_reentrant_victim_parent = NULL;
    fixture.next->fnPayloadU  = twfNextPayload;

    twfRequireEqualU32(fixture.trace.next_payload, 1, "the child payload never reached the parent transport");
    twfRequire(! lineIsAlive(fixture.parent_l), "the re-entrant close did not take effect");
    twfRequire(parent_ls->parent_state == NULL && ! lineIsAlive(fixture.child_l),
               "reentrant loss retained a stale parent or child");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "post-handoff work wrote the retired parent");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

static line_t *createClientSibling(muxclient_fixture_t *fixture, muxclient_lstate_t *parent_ls, mux_cid_t cid)
{
    return frameChild(fixture, parent_ls->l, cid, true);
}

static void destroySurvivingClientChild(muxclient_fixture_t *fixture, line_t *child_l)
{
    closeFrameEndpoint(fixture->prev, child_l);
}

static sbuf_t *makeControlFrame(muxclient_fixture_t *fixture, uint8_t flag, mux_cid_t cid)
{
    sbuf_t *buf = bufferpoolGetLargeBuffer(fixture->env.pool);
    buf         = sbufReserveSpace(buf, kMuxFrameLength);
    sbufSetLength(buf, kMuxFrameLength);
    writeFrameHeader(sbufGetMutablePtr(buf), 0, flag, cid);
    return buf;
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

static const uint32_t kStreamPayloadLengths[] = {0, 3, 0, 5, 0};

static void caseCoalescedDataStream(bool paused, bool empty_only)
{
    twfSetCase(empty_only ? "empty DATA consumes no child callback or queue entry"
                          : "coalesced DATA preserves stream bytes through child pressure");
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls   = lineGetState(fixture.child_l, fixture.mux);
    child_ls->open_frame_submitted = true;
    if (paused)
    {
        fixture.next->fnPayloadU = frameConsumeControl;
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
        tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, input);
        if (i < 2)
            twfRequire(fixture.trace.prev_payload == 0, "incomplete header reached a child");
    }
    twfRequire(tunnelInputBytes(parent_ls->t, parent_ls->l, kReceiveUp) == 0, "complete input remained retained");
    if (paused)
    {
        twfRequire(fixture.trace.prev_payload == 0, "DATA crossed a child gate");
        twfRequire(frameCost(child_ls->l).bytes == payload_bytes, "paused child changed stream bytes");
        twfRequire(empty_only ? frameQueued(child_ls->l) == 0 : frameQueued(child_ls->l) > 0,
                   "empty DATA retained a queue entry or nonempty DATA was lost");
        twfRequire(empty_only ? frameCost(child_ls->l).charge == 0 : frameCost(child_ls->l).charge > 0,
                   "child retention charge does not match stored data");
        frameUnblock(&fixture, fixture.child_l);
    }
    muxTestSettle();
    twfRequire(fixture.trace.prev_payload_bytes == payload_bytes, "DATA delivery changed byte count");
    if (empty_only)
        twfRequire(fixture.trace.prev_payload == 0, "empty DATA produced a Payload notification");
    else
        for (uint32_t i = 0; i < payload_bytes; ++i)
            twfRequire(fixture.capture[i] == (i < 3 ? 0xA1 : 0xA3), "coalescing changed stream order or bytes");
    twfRequire(frameQueued(child_ls->l) == 0 && frameCost(child_ls->l).charge == 0 &&
                   muxChildQueueUsage(parent_ls->parent_state).charge == 0,
               "drain retained child entries or allocation charges");
    fixtureTeardown(&fixture);
}

static void sendParsedTinyClientData(muxclient_fixture_t *fixture, uint32_t payload_length)
{
    const uint32_t batch_length = (2U * kMuxFrameLength) + payload_length + 1U;
    sbuf_t        *batch        = bufferpoolGetLargeBuffer(fixture->env.pool);
    batch                       = sbufReserveSpace(batch, batch_length);
    sbufSetLength(batch, batch_length);

    uint8_t *raw    = sbufGetMutablePtr(batch);
    uint32_t offset = appendInputFrame(raw, 0, kTestChildCid, kMuxFlagData, payload_length, 0x41);
    offset          = appendInputFrame(raw, offset, kTestChildCid + 1000U, kMuxFlagData, 1, 0x52);
    twfRequireEqualU32(offset, batch_length, "the tiny-frame parser batch has the wrong size");
    tunnelPrevDownstreamPayload(fixture->next, fixture->parent_l, batch);
}

static void caseDetachedConfiguration(void)
{
    twfSetCase("MuxClient validates explicit settings and detached backlog limits");
    const uint32_t previous_ram_profile = GSTATE.ram_profile;
    node_t         node                 = {0};

    GSTATE.ram_profile = kRamProfileL2Memory;
    cJSON *settings    = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":1,"
                                     "\"child-buffer-limit\":1000,\"child-buffer-resume-threshold\":2000,"
                                     "\"detached-buffer-limit\":0,\"detached-child-limit\":7}");
    twfRequire(settings != NULL, "failed to create explicit MuxClient settings");
    node.node_settings_json = settings;
    tunnel_t *mux           = muxclientTunnelCreate(&node);
    twfRequire(mux != NULL, "explicit detached MuxClient settings were rejected");
    muxclient_tstate_t *ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->limits.detached_buffer_limit, 0, "MuxClient zero byte limit was not preserved");
    twfRequireEqualU32(ts->limits.detached_child_limit, 7, "MuxClient explicit child limit was not preserved");
    twfRequireEqualU32(ts->limits.child_buffer_resume_threshold,
                       1000,
                       "MuxClient child resume threshold was not capped to its buffer limit");
    muxclientTunnelDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":1,"
                           "\"detached-buffer-limit\":-1}");
    twfRequire(settings != NULL, "failed to create invalid MuxClient settings");
    node.node_settings_json = settings;
    twfRequire(muxclientTunnelCreate(&node) == NULL, "negative detached MuxClient byte limit was accepted");
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":1,"
                           "\"child-buffer-resume-threshold\":0}");
    twfRequire(settings != NULL, "failed to create zero MuxClient resume-threshold settings");
    node.node_settings_json = settings;
    mux                     = muxclientTunnelCreate(&node);
    twfRequire(mux != NULL, "zero Reactive MuxClient child resume threshold was rejected");
    ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->limits.child_buffer_resume_threshold, 0, "zero threshold became a byte threshold");
    muxclientTunnelDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":100,\"max-children\":9}");
    twfRequire(settings != NULL, "failed to create explicit MuxClient max-children settings");
    node.node_settings_json = settings;
    mux                     = muxclientTunnelCreate(&node);
    twfRequire(mux != NULL, "valid MuxClient max-children setting was rejected");
    ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->limits.max_children, 9, "MuxClient max-children override was not preserved");
    muxclientTunnelDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);

    static const char *const invalid_max_children[] = {
        "{\"mode\":\"counter\",\"connection-capacity\":1,\"max-children\":0}",
        "{\"mode\":\"counter\",\"connection-capacity\":1,\"max-children\":-1}",
        "{\"mode\":\"counter\",\"connection-capacity\":1,\"max-children\":1.5}",
        "{\"mode\":\"counter\",\"connection-capacity\":1,\"max-children\":\"9\"}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_max_children); ++i)
    {
        settings = cJSON_Parse(invalid_max_children[i]);
        twfRequire(settings != NULL, "failed to create invalid MuxClient max-children settings");
        node.node_settings_json = settings;
        twfRequire(muxclientTunnelCreate(&node) == NULL, "invalid MuxClient max-children setting was accepted");
        cJSON_Delete(settings);
    }

    const char *keys[]   = {"ping-interval", "tolerance-ms"};
    const char *values[] = {"1", "15000", "2147483647", "0", "-1", "1.5", "\"1000\"", "true", "null", "2147483648"};
    for (size_t k = 0; k < ARRAY_SIZE(keys); ++k)
        for (size_t i = 0; i < ARRAY_SIZE(values); ++i)
        {
            char json[160];
            snprintf(
                json, sizeof(json), "{\"mode\":\"counter\",\"connection-capacity\":1,\"%s\":%s}", keys[k], values[i]);
            settings = cJSON_Parse(json);
            twfRequire(settings != NULL, "failed to construct keepalive settings");
            node.node_settings_json = settings;
            mux                     = muxclientTunnelCreate(&node);
            twfRequire((mux != NULL) == (i < 3), "invalid keepalive interval acceptance");
            if (mux != NULL)
            {
                ts = tunnelGetState(mux);
                twfRequire((k == 0 ? ts->ping_interval_ms : ts->pong_timeout_ms) ==
                               (uint32_t) strtoul(values[i], NULL, 10),
                           "keepalive interval override changed");
                muxclientTunnelDestroy(mux, wwLifecycleProcessShutdown());
            }
            cJSON_Delete(settings);
        }
    const char *booleans[] = {"true", "false", "0", "1", "null", "\"false\""};
    for (size_t i = 0; i < ARRAY_SIZE(booleans); ++i)
    {
        char json[128];
        snprintf(json, sizeof(json), "{\"mode\":\"counter\",\"connection-capacity\":1,\"keepalive\":%s}", booleans[i]);
        settings                = cJSON_Parse(json);
        node.node_settings_json = settings;
        mux                     = muxclientTunnelCreate(&node);
        twfRequire((mux != NULL) == (i < 2), "invalid keepalive switch acceptance");
        if (mux != NULL)
        {
            ts = tunnelGetState(mux);
            twfRequire(ts->keepalive == (i == 0), "keepalive switch not honored");
            muxclientTunnelDestroy(mux, wwLifecycleProcessShutdown());
        }
        cJSON_Delete(settings);
    }
    GSTATE.ram_profile = previous_ram_profile;
}

static void caseQuiescenceRefusesPayload(bool parent_input, bool paused)
{
    twfSetCase("Dispatch refuses MuxClient payload after worker quiescence");
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    if (paused)
        tunnelHoldPressure(fixture.prev, fixture.child_l, false);
    frameQuiesce(&fixture);

    // Late submissions transfer ownership without reaching Mux.
    if (parent_input)
    {
        sendParsedTinyClientData(&fixture, 1);
        sendParsedTinyClientData(&fixture, 1);
        tunnelPrevDownstreamPayload(
            fixture.next, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagFlowPause, kTestChildCid));
        tunnelPrevDownstreamPayload(
            fixture.next, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagFlowResume, kTestChildCid));
        sbuf_t *close = makeControlFrame(&fixture, kMuxFlagClose, kTestChildCid);
        twfRequire(tunnelSubmitPayload(fixture.next, fixture.parent_l, false, close, NULL, NULL) ==
                       kTunnelPayloadRefused,
                   "late Close passed dispatch after quiescence");
    }
    else
    {
        sbuf_t *buf = makePatternPayload(&fixture, 1);
        twfRequire(tunnelSubmitPayload(fixture.prev, fixture.child_l, true, buf, NULL, NULL) == kTunnelPayloadRefused,
                   "late child data passed dispatch after quiescence");
    }

    twfRequireEqualU32(fixture.trace.len, 0, "quiesced payload emitted MUX callbacks");
    twfRequire(child_ls->l == fixture.child_l && child_ls->parent == parent_ls,
               "quiesced payload changed child membership before cleanup");
    twfRequire(! child_ls->open_frame_submitted && ! child_ls->child_flow.peer_flow_paused &&
                   tunnelConsumerPaused(fixture.mux, fixture.child_l, false) == paused,
               "quiesced payload changed wire or flow-control state");
    requireEqualCharge(frameCost(child_ls->l).charge, 0, "quiesced payload retained child charge");
    requireEqualCharge(
        muxChildQueueUsage(parent_ls->parent_state).charge, 0, "quiesced payload retained parent charge");
    twfRequire(tunnelInputBytes(parent_ls->t, parent_ls->l, kReceiveUp) == 0 && frameQueued(child_ls->l) == 0,
               "quiesced payload retained input buffers");
    twfRequire(! lineInputCost(fixture.child_l, true).charge, "a quiesced writer retained late input");
    fixtureTeardown(&fixture);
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
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, LARGE_BUFFER_SIZE_RAM_HIGH);
    muxclient_lstate_t *child = lineGetState(fixture.child_l, fixture.mux);
    frameBlock(&fixture, fixture.child_l);
    child->open_frame_submitted = true;
    fixture.prev->fnPayloadD  = pooledFrameSink;
    pooled_frame_count        = 0;
    sbuf_t *batch             = NULL;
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
            tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, batch);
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
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 1);
    fixture.prev->fnPayloadD = directFrameSink;
    sbuf_t  *buf             = bufferpoolGetMediumBuffer(fixture.env.pool);
    uint8_t *raw             = sbufGetMutablePtr(buf);
    writeFrameHeader(raw, 4097, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < 4097; ++i)
        raw[kMuxFrameLength + i] = patternByte(i);
    sbufSetLength(buf, kMuxFrameLength + 4097);
    expected_forwarded_buffer = buf;
    tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, buf);
    twfRequire(expected_forwarded_buffer == NULL, "unpaused frame was held instead of forwarded");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static void caseFragmentedPausedFrameKeepsCarrierRemainder(void)
{
    twfSetCase("blocked child keeps an incomplete frame in the parser and drains it on Unblock before it ends");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 14097);
    muxclient_lstate_t *child   = lineGetState(fixture.child_l, fixture.mux);
    muxclient_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    fixture.next->fnPayloadU    = frameConsumeControl;
    tunnelHoldInput(fixture.prev, fixture.child_l, false);
    child->open_frame_submitted = true;
    const uint32_t first_bytes = 17;
    const uint32_t frame_bytes = kMuxFrameLength + 4097;
    const uint32_t trailing     = kMuxFrameLength + 10000;
    sbuf_t        *first        = bufferpoolGetLargeBuffer(fixture.env.pool);
    uint8_t       *raw          = sbufGetMutablePtr(first);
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
    tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, first);
    twfRequire(frameQueued(child->l) == 0 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == first_bytes - kMuxFrameLength,
               "incomplete DATA body left the parser for the blocked child queue");
    tunnelPrevDownstreamPayload(fixture.next, fixture.parent_l, second);
    twfRequire(fixture.trace.prev_payload == 0 && frameQueued(child->l) == 1 && frameCost(child->l).bytes == 4097,
               "completed frame crossed Block or was not retained as one entry");
    twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 10000,
               "incomplete DATA for the blocked child left the parser");
    tunnelReleaseInput(fixture.prev, fixture.child_l, false);
    muxTestSettle();
    twfRequire(fixture.trace.prev_payload_bytes == 14097 && frameCost(child->l).charge == 0 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "Unblock did not drain retained and kept bytes before frame completion");
    for (uint32_t i = 0; i < 14097; ++i)
        twfRequire(fixture.capture[i] == (i < 4097 ? (uint8_t) i : 'x'), "fragment drain changed FIFO bytes");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static bool      strict_paused;
static bool      strict_pause_next;

static input_result_t strictParentPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(! strict_paused, "parent received Payload after Pause and before Resume");
    twfRecordNextPayload(t, l, buf);
    if (strict_pause_next)
    {
        strict_pause_next = false;
        strict_paused     = true;
        tunnelHoldPressure(t, l, true);
    }
    return kInputReady;
}

static void caseStrictParentPause(void)
{
    twfSetCase("all parent output obeys strict Pause and drains in FIFO order");
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 4096);
    strict_paused              = false;
    strict_pause_next          = true;
    fixture.next->fnPayloadU   = strictParentPayload;
    muxclient_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    tunnelNextUpstreamPayload(fixture.prev, fixture.child_l, makePatternPayload(&fixture, 1));
    line_t *sibling = createClientSibling(&fixture, parent, 8);
    ((muxclient_lstate_t *) lineGetState(sibling, fixture.mux))->open_frame_submitted = false;
    tunnelHoldPressure(fixture.prev, sibling, false);
    tunnelNextUpstreamPayload(fixture.prev, sibling, makePatternPayload(&fixture, 2));
    tunnelHoldPressure(fixture.prev, fixture.child_l, false);
    twfRequireEqualU32(fixture.trace.next_payload, 1, "output crossed transport Pause");
    strict_paused = false;
    tunnelReleaseInput(fixture.next, fixture.parent_l, true);
    muxTestSettle();
    twfRequireEqualU32(fixture.trace.next_payload, 4, "Resume did not drain all output");
    frame_view_t frames[8];
    uint32_t     count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, 8);
    twfRequire(count == 6 && frames[2].flags == kMuxFlagOpen && frames[2].cid == 8 && frames[3].flags == kMuxFlagData &&
                   frames[4].flags == kMuxFlagFlowPause && frames[4].cid == 8 && frames[5].flags == kMuxFlagFlowPause &&
                   frames[5].cid == kTestChildCid,
               "retained frames lost FIFO order");
    fixtureTeardown(&fixture);
}

#include "mux_parent_output_cases.h"

int main(void)
{
    runParentOutputCases();
    caseStrictParentPause();
    caseFragmentedPausedFrameKeepsCarrierRemainder();
    caseUnpausedFrameKeepsReceiveAllocation();
    casePooledRetainedFrames(false);
    casePooledRetainedFrames(true);
    caseQuiescenceRefusesPayload(false, false);
    caseQuiescenceRefusesPayload(true, false);
    caseQuiescenceRefusesPayload(true, true);
    caseUpstreamFraming(kMuxMaxDataFrameLength, 1, "a payload exactly at the per-frame limit stays one frame");
    caseUpstreamFraming(kMuxMaxDataFrameLength + 1U, 2, "a payload one byte over the limit becomes two frames");
    caseUpstreamFraming((3U * kMuxMaxDataFrameLength) - 5U, 3, "a payload spanning three frames is fragmented");

    caseCoalescedDataStream(false, false);
    caseCoalescedDataStream(true, false);
    caseCoalescedDataStream(true, true);
    caseUpstreamFraming(0, 1, "an empty child payload produces one Data frame");
    caseLargeCompleteBatchIsDrained();
    caseReentrantParentCloseReturnsImmediately();
    caseDetachedConfiguration();

    printf("muxclient_frame_encoding_test: all cases passed\n");
    return 0;
}
