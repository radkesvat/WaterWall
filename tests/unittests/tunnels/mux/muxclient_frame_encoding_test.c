/*
 * Covers: muxclient frame encoding; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: caseUpstreamFraming, caseLargeCompleteBatchIsDrained,
 * caseReentrantParentCloseReturnsImmediately, caseParentBufferLimitClosesActualLargestQueue,
 * caseParentBufferLimitCanBeDisabled, caseCoalescedDataStream,
 * caseParsedTinyFrameUsesAllocationCharge, caseParsedTinyFrameTransfersToDetachedAccounting; the driver
 * lists the remaining cases
 * Checks: Assertion labels include: the encoded stream ends inside a frame header; the encoded stream has
 * more frames than the test can hold; the encoded stream ends inside a frame body; a fragment carries a
 * flag other than Data
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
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

typedef struct muxclient_fixture_s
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
} muxclient_fixture_t;

static void fixtureSetup(muxclient_fixture_t *fixture, uint32_t capture_capacity)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, g_pool_size, g_small_size, kMuxFrameLength * 2);

    fixture->capture = memoryAllocate(capture_capacity);
    twfRequire(fixture->capture != NULL, "failed to allocate the neighbour capture buffer");
    fixture->trace.capture          = fixture->capture;
    fixture->trace.capture_capacity = capture_capacity;

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    // One inline owner-worker state slot.
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxclient_tstate_t) + sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));
    twfRequire(fixture->mux != NULL, "failed to create the MuxClient tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->next);

    muxclient_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->concurrency_mode              = kConcurrencyModeCounter;
    ts->concurrency_capacity          = 1024;
    ts->child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_loss_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});

    twfLinePoolSetup(&fixture->lines, fixture->mux->lstate_size, 16);
    fixture->parent_l = twfLinePoolCreateLine(&fixture->lines);
    fixture->child_l  = twfLinePoolCreateLine(&fixture->lines);

    muxclient_lstate_t *parent_ls = lineGetState(fixture->parent_l, fixture->mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture->child_l, fixture->mux);

    muxclientLinestateInitialize(fixture->mux, parent_ls, fixture->parent_l, false, 0);
    muxclientRegisterParent(tunnelGetState(fixture->mux), parent_ls);
    muxclientLinestateInitialize(fixture->mux, child_ls, fixture->child_l, true, kTestChildCid);
    muxclientJoinConnection(parent_ls, child_ls);
}

static void fixtureTeardown(muxclient_fixture_t *fixture)
{
    muxclient_lstate_t *parent_ls = fixture->parent_l != NULL ? lineGetState(fixture->parent_l, fixture->mux) : NULL;
    muxclient_lstate_t *child_ls  = fixture->child_l != NULL ? lineGetState(fixture->child_l, fixture->mux) : NULL;

    if (child_ls != NULL && child_ls->l != NULL)
    {
        if (child_ls->parent != NULL)
        {
            muxclientLeaveConnection(child_ls);
            muxclientReleaseParentInputForChildClose(parent_ls, child_ls);
        }
        muxclientLinestateDestroy(child_ls);
    }
    if (parent_ls != NULL && parent_ls->l != NULL)
    {
        muxclientUnregisterParent(tunnelGetState(fixture->mux), parent_ls);
        muxclientLinestateDestroy(parent_ls);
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
    memoryFree(fixture->capture);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->mux);
    tunnelDestroy(fixture->next);
    masterpoolMakeEmpty(fixture->lines.master);
    twfLinePoolTeardown(&fixture->lines);
    twfWorkerEnvTeardown(&fixture->env);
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
    muxclientTunnelUpStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, payload_length));

    frame_view_t frames[kTestMaxFrames];
    uint32_t     frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, kTestMaxFrames);

    twfRequireEqualU32(frame_count, expected_data_frames + 1U, "the first payload produced the wrong frame count");
    twfRequireEqualU32(frames[0].flags, kMuxFlagOpen, "the first frame of a new child is not an Open frame");
    twfRequireEqualU32(frames[0].length, 0, "the Open frame is not zero length");
    twfRequireEqualU32(frames[0].cid, kTestChildCid, "the Open frame carries the wrong connection id");
    requireReassembledPattern(frames, frame_count, 1, payload_length);

    // second payload of the same child: no second Open frame
    fixture.trace.capture_len = 0;
    muxclientTunnelUpStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, payload_length));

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
    ((muxclient_tstate_t *) tunnelGetState(fixture.mux))->parent_buffer_limit = 4096;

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
    muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, batch);

    twfRequire(lineIsAlive(fixture.parent_l), "the parent line was closed by a batch of complete frames");
    twfRequireEqualU32(fixture.trace.prev_payload, kBatchFrames + 1U, "not every complete frame reached the child");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, produced + 3U, "the drained frames lost bytes");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "a child was finished while draining legal frames");

    for (uint32_t i = 0; i < produced; ++i)
    {
        twfRequire(fixture.capture[i] == patternByte(i), "the drained frames arrived out of order");
    }

    muxclient_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    twfRequire(splicestreamBodyBytes(parent->parent_state->read_stream) == 0,
               "partial DATA body was retained instead of delivered immediately");
    sbuf_t *tail = bufferpoolGetSmallBuffer(fixture.env.pool);
    memset(sbufGetMutablePtr(tail), 0x5a, 14);
    sbufSetLength(tail, 14);
    muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, tail);
    twfRequire(fixture.trace.prev_payload == kBatchFrames + 2U &&
                   splicestreamLength(parent->parent_state->read_stream) == 0,
               "partial frame after a large complete batch lost its remaining bytes");
    for (uint32_t i = produced; i < produced + 17U; ++i)
        twfRequire(fixture.capture[i] == 0x5a, "partial-frame body after batch changed");
    fixtureTeardown(&fixture);
}

/*
 * A parent that dies re-entrantly while a child payload is being forwarded must not be touched again.
 */
static line_t *g_reentrant_victim_parent = NULL;

static void killParentOnPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twf_trace_t *trace = twfTrace(t);
    ++trace->next_payload;
    trace->next_payload_bytes += sbufGetLength(buf);
    lineReuseBuffer(l, buf);

    if (g_reentrant_victim_parent != NULL)
    {
        g_reentrant_victim_parent->alive = false;
    }
}

static void caseReentrantParentCloseReturnsImmediately(void)
{
    twfSetCase("a re-entrant parent close stops the upstream payload path");

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 4096);

    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);

    g_reentrant_victim_parent = fixture.parent_l;
    fixture.next->fnPayloadU  = killParentOnPayload;

    muxclientTunnelUpStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, 32));

    g_reentrant_victim_parent = NULL;
    fixture.next->fnPayloadU  = twfNextPayload;

    twfRequireEqualU32(fixture.trace.next_payload, 1, "the child payload never reached the parent transport");
    twfRequire(! lineIsAlive(fixture.parent_l), "the re-entrant close did not take effect");
    twfRequire(parent_ls->parent_state->output.pumping,
               "the payload path reset parent state after the parent had died");
    twfRequireNoLeakedBuffers();

    // Put the line back into a shape the shared teardown can clean up.
    fixture.parent_l->alive = true;
    parent_ls->parent_state->output.pumping = false;

    fixtureTeardown(&fixture);
}

static line_t *createPausedClientChild(muxclient_fixture_t *fixture, muxclient_lstate_t *parent_ls, mux_cid_t cid)
{
    line_t             *child_l  = twfLinePoolCreateLine(&fixture->lines);
    muxclient_lstate_t *child_ls = lineGetState(child_l, fixture->mux);

    muxclientLinestateInitialize(fixture->mux, child_ls, child_l, true, cid);
    child_ls->paused = true;
    child_ls->open_frame_submitted = true; // incoming-data fixture represents an already opened CID
    muxclientJoinConnection(parent_ls, child_ls);
    return child_l;
}

static void destroySurvivingClientChild(muxclient_fixture_t *fixture, line_t *child_l)
{
    muxclient_lstate_t *child_ls = lineGetState(child_l, fixture->mux);
    muxclientLeaveConnection(child_ls);
    muxclient_lstate_t *parent_ls = lineGetState(fixture->parent_l, fixture->mux);
    muxclientReleaseParentInputForChildClose(parent_ls, child_ls);
    muxclientLinestateDestroy(child_ls);
    lineDestroy(child_l);
}

/*
 * This shape catches the average-based policy from PR #332. The trigger is the
 * most-recently-active child has one retained allocation containing 20 KiB,
 * while an older stalled child has two 4097-byte medium allocations. The largest
 * retained charge and largest logical payload therefore select different
 * children. Three idle children also distinguish an average-based heuristic.
 */
static void caseParentBufferLimitClosesActualLargestQueue(void)
{
    twfSetCase("the parent buffer limit closes the actual largest queued child");

    enum
    {
        kIdleChildren = 3,
        kLargeEntry   = 4097,
        kTriggerQueue = 20u * 1024u,
    };

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 256);

    muxclient_tstate_t *ts         = tunnelGetState(fixture.mux);
    muxclient_lstate_t *parent_ls  = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *trigger_ls = lineGetState(fixture.child_l, fixture.mux);

    sbuf_t      *medium       = bufferpoolGetMediumBuffer(fixture.env.pool);
    const size_t entry_charge = sbufGetAllocationCharge(medium);
    bufferpoolReuseBuffer(fixture.env.pool, medium);
    twfRequire(entry_charge <= UINT32_MAX / 3U, "test parent charge is not representable by the setting");
    ts->parent_buffer_limit = (uint32_t) (3U * entry_charge);
    trigger_ls->paused      = true;

    line_t *large_l = createPausedClientChild(&fixture, parent_ls, kTestChildCid + 1U);
    line_t *idle[kIdleChildren];
    for (uint32_t i = 0; i < (uint32_t) kIdleChildren; ++i)
    {
        idle[i] = createPausedClientChild(&fixture, parent_ls, kTestChildCid + 2U + i);
    }

    // The frame parser keeps recently active children at the front. Reinsert the
    // trigger there so the regression fails if selection merely walks from the head.
    muxclientLeaveConnection(trigger_ls);
    bufferqueueDestroy(&trigger_ls->pending_child_data);
    muxclientJoinConnection(parent_ls, trigger_ls);

    muxclient_lstate_t *large_ls = lineGetState(large_l, fixture.mux);
    twfRequire(muxclientQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, large_ls, makePatternPayload(&fixture, kLargeEntry)),
               "queueing the first large-child entry tore down the parent");
    twfRequire(muxclientQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, large_ls, makePatternPayload(&fixture, kLargeEntry)),
               "queueing the second large-child entry tore down the parent");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       2U * entry_charge,
                       "the first child did not add two exact allocation charges");
    requireEqualCharge(bufferqueueGetCharge(&large_ls->pending_child_data),
                       2U * entry_charge,
                       "the largest child did not retain its two allocation charges");
    twfRequire(bufferqueueGetLength(&large_ls->pending_child_data) < kTriggerQueue,
               "the largest-charge child must have less logical payload than the trigger");

    twfRequire(
        muxclientQueueChildPayload(
            fixture.mux, fixture.parent_l, ts, parent_ls, trigger_ls, makePatternPayload(&fixture, kTriggerQueue)),
        "shedding the largest child tore down the parent");

    twfRequire(lineIsAlive(fixture.parent_l), "the shared parent was closed under child queue pressure");
    twfRequire(lineIsAlive(large_l), "MuxClient must not destroy the borrowed child line");
    twfRequireLineStateZeroed(large_l, fixture.mux, "the actual largest child was not shed");
    twfRequire(trigger_ls->parent == parent_ls, "the smaller trigger child was shed instead of the largest queue");
    twfRequireEqualU32(parent_ls->children_count, 1U + kIdleChildren, "the shed child was not unlinked exactly once");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       entry_charge,
                       "closing the largest child did not release its retained charge");
    requireEqualCharge(bufferqueueGetCharge(&trigger_ls->pending_child_data),
                       entry_charge,
                       "the surviving trigger child has the wrong retained charge");
    twfRequireEqualU32((uint32_t) bufferqueueGetLength(&trigger_ls->pending_child_data),
                       kTriggerQueue,
                       "shedding changed the surviving trigger child's logical payload");
    twfRequireEqualText(
        fixture.trace.seq, "fP", "queue pressure must emit one Close and child Finish without pausing the parent");

    frame_view_t frames[2];
    uint32_t     frame_count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, 2);
    twfRequireEqualU32(frame_count, 1, "parent shedding emitted more than one control frame");
    twfRequireEqualU32(frames[0].flags, kMuxFlagClose, "parent shedding did not emit a Close frame");
    twfRequireEqualU32(frames[0].cid, kTestChildCid + 1U, "parent shedding announced the wrong child cid");

    for (uint32_t i = 0; i < (uint32_t) kIdleChildren; ++i)
    {
        destroySurvivingClientChild(&fixture, idle[i]);
    }
    lineDestroy(large_l);
    fixtureTeardown(&fixture);
}

static void caseParentBufferLimitCanBeDisabled(void)
{
    twfSetCase("parent-buffer-limit zero disables aggregate shedding");

    enum
    {
        kQueuedBytes = 256u * 1024u
    };

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 32);

    muxclient_tstate_t *ts        = tunnelGetState(fixture.mux);
    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);

    ts->parent_buffer_limit = kMuxParentBufferLimitUnlimited;
    child_ls->paused        = true;

    twfRequire(muxclientQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, child_ls, makePatternPayload(&fixture, kQueuedBytes)),
               "an unlimited parent budget tore down the parent");
    twfRequire(child_ls->parent == parent_ls, "an unlimited parent budget shed its child");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       pooledBufferCharge(fixture.env.pool, false),
                       "the unlimited parent budget lost retained-charge accounting");
    twfRequireEqualText(fixture.trace.seq, "", "an unlimited parent budget emitted flow or close callbacks");

    fixtureTeardown(&fixture);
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
    child_ls->paused               = paused;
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
        muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, input);
        if (i < 2)
            twfRequire(fixture.trace.prev_payload == 0, "incomplete header reached a child");
    }
    twfRequire(splicestreamLength(parent_ls->parent_state->read_stream) == 0, "complete input remained retained");
    if (paused)
    {
        twfRequire(fixture.trace.prev_payload == 0, "DATA crossed child Pause");
        twfRequire(bufferqueueGetLength(&child_ls->pending_child_data) == payload_bytes,
                   "paused child changed stream bytes");
        twfRequire(empty_only ? bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0
                              : bufferqueueGetEntryCount(&child_ls->pending_child_data) > 0,
                   "empty DATA retained a queue entry or nonempty DATA was lost");
        twfRequire(empty_only ? bufferqueueGetCharge(&child_ls->pending_child_data) == 0
                              : bufferqueueGetCharge(&child_ls->pending_child_data) > 0,
                   "child retention charge does not match stored data");
        muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);
    }
    twfRequire(fixture.trace.prev_payload_bytes == payload_bytes, "DATA delivery changed byte count");
    if (empty_only)
        twfRequire(fixture.trace.prev_payload == 0, "empty DATA produced a Payload notification");
    else
        for (uint32_t i = 0; i < payload_bytes; ++i)
            twfRequire(fixture.capture[i] == (i < 3 ? 0xA1 : 0xA3), "coalescing changed stream order or bytes");
    twfRequire(bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0 &&
                   bufferqueueGetCharge(&child_ls->pending_child_data) == 0 &&
                   bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge == 0,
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
    muxclientTunnelDownStreamPayload(fixture->mux, fixture->parent_l, batch);
}

static void caseParsedTinyFrameUsesAllocationCharge(uint32_t payload_length, const char *case_name)
{
    twfSetCase(case_name);

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 64);

    muxclient_tstate_t *ts        = tunnelGetState(fixture.mux);
    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    const size_t        charge    = pooledBufferCharge(fixture.env.pool, true);
    twfRequire(charge <= UINT32_MAX / 2U, "tiny-frame child charge limit is not representable");

    ts->child_buffer_limit    = (uint32_t) (2U * charge);
    ts->parent_buffer_limit   = kMuxParentBufferLimitUnlimited;
    child_ls->paused          = true;
    child_ls->open_frame_submitted = true;
    line_t *sibling_l         = createPausedClientChild(&fixture, parent_ls, kTestChildCid + 1U);

    sendParsedTinyClientData(&fixture, payload_length);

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

    sendParsedTinyClientData(&fixture, payload_length);

    twfRequire(lineIsAlive(fixture.parent_l), "a tiny-frame child limit closed the owned parent");
    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed its borrowed offending child");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "the tiny-frame limit retained offending child state");
    twfRequire(lineIsAlive(sibling_l), "the tiny-frame child limit closed a sibling");
    muxclient_lstate_t *sibling_ls = lineGetState(sibling_l, fixture.mux);
    twfRequire(sibling_ls->parent == parent_ls, "the tiny-frame child limit detached a sibling");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       0,
                       "the tiny-frame child close retained parent allocation charge");
    twfRequireEqualText(fixture.trace.seq, "fP", "the tiny-frame limit used the wrong close directions");

    destroySurvivingClientChild(&fixture, sibling_l);
    fixtureTeardown(&fixture);
}

static void caseParsedTinyFrameTransfersToDetachedAccounting(void)
{
    twfSetCase("MuxClient transfers a parsed one-byte Data allocation through detached drain");

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 32);

    muxclient_tstate_t *ts                = tunnelGetState(fixture.mux);
    muxclient_lstate_t *parent_ls         = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls          = lineGetState(fixture.child_l, fixture.mux);
    const size_t        charge            = pooledBufferCharge(fixture.env.pool, true);
    child_ls->paused                      = true;
    child_ls->open_frame_submitted        = true;
    ts->worker_states[0].unsatisfied_line = fixture.parent_l;

    sendParsedTinyClientData(&fixture, 1);
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       charge,
                       "the parsed one-byte Data frame did not charge its child queue");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       charge,
                       "the parsed one-byte Data frame did not charge its parent queue");

    lineRef(fixture.parent_l);
    muxclientTunnelDownStreamFinish(fixture.mux, fixture.parent_l);
    twfRequire(! lineIsAlive(fixture.parent_l), "tiny-frame parent loss left the owned parent alive");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "tiny-frame parent loss retained parent state");
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       charge,
                       "tiny-frame parent loss changed the child allocation charge");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       charge,
                       "tiny-frame parent loss did not transfer the exact detached charge");
    twfRequireEqualU32(
        ts->worker_states[0].detached_child_count, 1, "tiny-frame parent loss lost detached child accounting");
    lineUnref(fixture.parent_l);
    fixture.parent_l = NULL;

    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       0,
                       "tiny-frame detached drain retained aggregate charge");
    twfRequireEqualU32(
        ts->worker_states[0].detached_child_count, 0, "tiny-frame detached drain retained child accounting");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "tiny-frame detached drain retained child state");
    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed its borrowed tiny-frame child");

    fixtureTeardown(&fixture);
}

static void caseQueueLimitClosesOnlyClientChild(void)
{
    twfSetCase("MuxClient child charge limit closes only the affected borrowed child");

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 32);

    muxclient_tstate_t *ts        = tunnelGetState(fixture.mux);
    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    child_ls->paused              = true;
    child_ls->open_frame_submitted = true;

    ts->child_buffer_limit = 1;
    twfRequire(muxclientQueueChildPayload(
                   fixture.mux, fixture.parent_l, ts, parent_ls, child_ls, makePatternPayload(&fixture, 1)),
               "child charge limit tore down the client parent");

    twfRequire(lineIsAlive(fixture.parent_l), "child charge limit closed the client parent");
    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed the affected borrowed child");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "child charge limit retained child state");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       0,
                       "child charge limit mutated parent charge accounting");
    twfRequireEqualText(fixture.trace.seq, "fP", "child charge limit used the wrong close directions");

    fixtureTeardown(&fixture);
}

static void queueTwoPausedClientPayloads(muxclient_fixture_t *fixture, uint32_t first_len, uint32_t second_len)
{
    muxclient_tstate_t *ts        = tunnelGetState(fixture->mux);
    muxclient_lstate_t *parent_ls = lineGetState(fixture->parent_l, fixture->mux);
    muxclient_lstate_t *child_ls  = fixture->child_l != NULL ? lineGetState(fixture->child_l, fixture->mux) : NULL;

    child_ls->paused          = true;
    child_ls->open_frame_submitted = true;
    twfRequire(muxclientQueueChildPayload(
                   fixture->mux, fixture->parent_l, ts, parent_ls, child_ls, makePatternPayload(fixture, first_len)),
               "queueing the first paused child payload failed");
    twfRequire(muxclientQueueChildPayload(
                   fixture->mux, fixture->parent_l, ts, parent_ls, child_ls, makePatternPayload(fixture, second_len)),
               "queueing the second paused child payload failed");
}

static void caseConfiguredResumeThresholdControlsFlowResume(void)
{
    twfSetCase("MuxClient configured child resume threshold controls FlowResume timing");

    enum
    {
        kFirst     = 10,
        kSecond    = 10,
        kThreshold = 5,
    };

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, kFirst + kSecond + kMuxFrameLength);

    muxclient_tstate_t *ts            = tunnelGetState(fixture.mux);
    muxclient_lstate_t *child_ls      = lineGetState(fixture.child_l, fixture.mux);
    ts->child_buffer_resume_threshold = kThreshold;
    child_ls->flow_paused_sent        = true;
    queueTwoPausedClientPayloads(&fixture, kFirst, kSecond);

    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);

    twfRequireEqualText(fixture.trace.seq, "ppP", "MuxClient sent FlowResume above its configured threshold");
    twfRequireEqualU32(fixture.trace.prev_payload, 2, "MuxClient did not drain both queued child payloads");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "MuxClient did not send exactly one FlowResume frame");
    twfRequire(fixture.capture[kFirst + kSecond + 3U] == kMuxFlagFlowResume,
               "MuxClient emitted the wrong control frame at its configured resume threshold");
    twfRequire(! child_ls->flow_paused_sent, "MuxClient retained its sent-pause latch after FlowResume");

    fixtureTeardown(&fixture);
}

static void casePeerCloseWaitsForResume(void)
{
    twfSetCase("MuxClient peer Close waits for a paused child queue to drain");

    enum
    {
        kFirst  = 13,
        kSecond = 17
    };
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    queueTwoPausedClientPayloads(&fixture, kFirst, kSecond);

    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);

    muxclientTunnelDownStreamPayload(
        fixture.mux, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagClose, kTestChildCid));

    twfRequireEqualU32(fixture.trace.prev_payload, 0, "peer Close forced Payload through child Pause");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "peer Close finished the child before its queue drained");
    twfRequire(child_ls->close_state == kMuxClientChildClosePeerDraining,
               "peer Close did not publish the draining state");
    twfRequire(child_ls->parent == parent_ls, "a blocked peer-close child was removed from CID routing");
    const size_t entry_charge = pooledBufferCharge(fixture.env.pool, true);
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       2U * entry_charge,
                       "peer Close changed child retained-charge accounting before delivery");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       2U * entry_charge,
                       "peer Close changed parent retained-charge accounting before delivery");

    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);

    twfRequireEqualText(fixture.trace.seq, "uppf", "peer Close did not preserve Pause, FIFO Payload, Finish order");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, kFirst + kSecond, "peer-close drain lost queued bytes");
    twfRequireEqualU32(parent_ls->children_count, 0, "peer-close completion left the child attached");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       0,
                       "peer-close completion left parent charge accounted");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "peer-close completion left child state alive");

    fixtureTeardown(&fixture);
}

static void casePeerCloseDropsLateFramesAndKeepsSiblingProgress(void)
{
    twfSetCase("MuxClient drops same-batch late frames for a draining cid while a sibling progresses");

    enum
    {
        kFirst       = 11,
        kLate        = 13,
        kSibling     = 17,
        kSiblingCid  = kTestChildCid + 1U,
        kBatchFrames = 7,
        kBatchBytes  = (kBatchFrames * kMuxFrameLength) + kFirst + kLate + kSibling
    };

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, kFirst + kSibling);

    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    child_ls->paused              = true;
    child_ls->open_frame_submitted = true;

    line_t             *sibling_l  = createPausedClientChild(&fixture, parent_ls, kSiblingCid);
    muxclient_lstate_t *sibling_ls = lineGetState(sibling_l, fixture.mux);
    sibling_ls->paused             = false;
    sibling_ls->open_frame_submitted = true;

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
    twfRequireEqualU32(offset, kBatchBytes, "the mixed MuxClient input batch has the wrong size");

    muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, batch);

    twfRequire(lineIsAlive(fixture.parent_l), "late terminal frames killed the shared parent");
    twfRequire(child_ls->close_state == kMuxClientChildClosePeerDraining,
               "same-batch Close did not retain the terminal cid for ordered draining");
    twfRequire(child_ls->parent == parent_ls, "same-batch Close removed the blocked cid from routing");
    twfRequire(! child_ls->child_flow.peer_flow_paused && ! child_ls->child_flow.parent_write_paused,
               "late flow-control frames changed terminal child source state");
    twfRequireEqualU32((uint32_t) bufferqueueGetLength(&child_ls->pending_child_data),
                       kFirst,
                       "late Data changed the terminal child's retained FIFO");
    const sbuf_t *retained = bufferqueueFront(&child_ls->pending_child_data);
    twfRequire(retained != NULL, "the pre-Close payload queue has no retained buffer");
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       sbufGetAllocationCharge(retained),
                       "late Data changed child retained-charge accounting");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       bufferqueueGetCharge(&child_ls->pending_child_data),
                       "late Data changed parent retained-charge accounting");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "the writable sibling did not progress in the same parser pass");
    twfRequireEqualU32(
        fixture.trace.prev_payload_bytes, kSibling, "late terminal Data was delivered or sibling bytes were lost");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "duplicate Close completed the blocked child early");

    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);

    twfRequireEqualU32(fixture.trace.prev_payload, 2, "the retained pre-Close payload was not delivered once");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes,
                       kSibling + kFirst,
                       "terminal drain delivered bytes after Close or lost pre-Close bytes");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "terminal drain did not finish exactly once");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "terminal child state survived the ordered drain");
    for (uint32_t i = 0; i < kSibling; ++i)
    {
        twfRequire(fixture.capture[i] == 0x52, "the sibling payload was reordered or corrupted");
    }
    for (uint32_t i = kSibling; i < kSibling + kFirst; ++i)
    {
        twfRequire(fixture.capture[i] == 0x31, "the pre-Close payload was reordered or corrupted");
    }

    destroySurvivingClientChild(&fixture, sibling_l);
    fixtureTeardown(&fixture);
}

static void caseParentLossDetachesAndDrainsBorrowedChild(void)
{
    twfSetCase("MuxClient parent loss detaches a paused borrowed child until Resume");

    enum
    {
        kFirst  = 19,
        kSecond = 23
    };
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    queueTwoPausedClientPayloads(&fixture, kFirst, kSecond);

    muxclient_tstate_t *ts                = tunnelGetState(fixture.mux);
    muxclient_lstate_t *child_ls          = lineGetState(fixture.child_l, fixture.mux);
    ts->worker_states[0].unsatisfied_line = fixture.parent_l;

    lineRef(fixture.parent_l);
    muxclientTunnelDownStreamFinish(fixture.mux, fixture.parent_l);

    twfRequire(! lineIsAlive(fixture.parent_l), "MuxClient parent Finish left its owned parent alive");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "MuxClient parent Finish retained parent state");
    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed a borrowed detached child");
    twfRequire(child_ls->is_child, "detachment changed the immutable child role");
    twfRequire(child_ls->parent == NULL, "detached borrowed child retained the dead parent pointer");
    twfRequire(child_ls->pending_child_data.budget == &ts->worker_states[0].detached_queue_budget,
               "detached borrowed queue retained the former parent's budget");
    twfRequire(child_ls->close_state == kMuxClientChildCloseParentGoneDraining,
               "parent loss did not publish detached drain state");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 1, "detached borrowed child count is wrong");
    const size_t entry_charge = pooledBufferCharge(fixture.env.pool, true);
    requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                       2U * entry_charge,
                       "detached borrowed child retained the wrong allocation charge");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       2U * entry_charge,
                       "detached borrowed aggregate charge is wrong");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "parent loss forced Payload through child Pause");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "parent loss finished a blocked child early");

    lineUnref(fixture.parent_l);
    fixture.parent_l = NULL;

    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);

    twfRequireEqualText(fixture.trace.seq, "uppf", "detached borrowed drain did not preserve callback order");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, kFirst + kSecond, "detached borrowed drain lost bytes");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 0, "detached borrowed count survived completion");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       0,
                       "detached borrowed charge survived completion");
    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed its borrowed child after detached drain");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "detached borrowed child state survived completion");

    fixtureTeardown(&fixture);
}

static void caseParentLossRetainsPausedEmptyBorrowedChild(void)
{
    twfSetCase("MuxClient detached child count remains independent of empty queue charge");

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 32);

    muxclient_tstate_t *ts                = tunnelGetState(fixture.mux);
    muxclient_lstate_t *child_ls          = lineGetState(fixture.child_l, fixture.mux);
    child_ls->paused                      = true;
    ts->worker_states[0].unsatisfied_line = fixture.parent_l;

    lineRef(fixture.parent_l);
    muxclientTunnelDownStreamFinish(fixture.mux, fixture.parent_l);

    twfRequire(! lineIsAlive(fixture.parent_l), "empty-queue parent loss left the owned parent alive");
    twfRequire(child_ls->close_state == kMuxClientChildCloseParentGoneDraining && child_ls->parent == NULL,
               "empty-queue borrowed child did not enter detached drain state");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 1, "empty-queue detached child was not counted");
    twfRequire(child_ls->pending_child_data.budget == &ts->worker_states[0].detached_queue_budget,
               "empty detached borrowed queue retained the former parent's budget");
    requireEqualCharge(
        bufferqueueGetCharge(&child_ls->pending_child_data), 0, "empty detached child acquired queue charge");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       0,
                       "empty detached registry acquired queue charge");

    lineUnref(fixture.parent_l);
    fixture.parent_l = NULL;
    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);

    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed its empty detached borrowed child");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "empty detached borrowed child retained Mux state");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 0, "empty detached child count survived Resume");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       0,
                       "empty detached charge survived Resume");

    fixtureTeardown(&fixture);
}

static void caseDetachedConfiguration(void)
{
    twfSetCase("MuxClient detached backlog configuration follows RAM profile and validates overrides");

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
        cJSON *settings    = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":1}");
        twfRequire(settings != NULL, "failed to create default MuxClient settings");
        node.node_settings_json = settings;

        tunnel_t *mux = muxclientTunnelCreate(&node);
        twfRequire(mux != NULL, "profile-derived detached MuxClient settings were rejected");
        muxclient_tstate_t *ts = tunnelGetState(mux);
        twfRequire(ts->keepalive, "MuxClient keepalive must default on");
        twfRequireEqualU32(ts->child_buffer_limit, 134217728U, "default MuxClient child buffer limit must be 128 MiB");
        twfRequireEqualU32(ts->ping_interval_ms, 15000, "default Ping interval changed");
        twfRequireEqualU32(ts->pong_timeout_ms, 45000, "default Pong tolerance changed");
        twfRequireEqualU32(
            ts->detached_buffer_limit, profiles[i].buffer_limit, "profile-derived MuxClient byte limit drifted");
        twfRequireEqualU32(
            ts->detached_child_limit, profiles[i].child_limit, "profile-derived MuxClient child limit drifted");
        twfRequireEqualU32(
            ts->child_buffer_resume_threshold, 524288U, "default MuxClient child resume threshold must be 512 KiB");
        twfRequireEqualU32(
            ts->max_children, kMuxDefaultMaxChildrenPerParent, "default MuxClient per-parent child limit drifted");
        muxclientTunnelDestroy(mux, wwLifecycleProcessShutdown());
        cJSON_Delete(settings);
    }

    GSTATE.ram_profile = kRamProfileL2Memory;
    cJSON *settings    = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":1,"
                                     "\"child-buffer-limit\":1000,\"child-buffer-resume-threshold\":2000,"
                                     "\"detached-buffer-limit\":0,\"detached-child-limit\":7}");
    twfRequire(settings != NULL, "failed to create explicit MuxClient settings");
    node.node_settings_json = settings;
    tunnel_t *mux           = muxclientTunnelCreate(&node);
    twfRequire(mux != NULL, "explicit detached MuxClient settings were rejected");
    muxclient_tstate_t *ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->detached_buffer_limit, 0, "MuxClient zero byte limit was not preserved");
    twfRequireEqualU32(ts->detached_child_limit, 7, "MuxClient explicit child limit was not preserved");
    twfRequireEqualU32(
        ts->child_buffer_resume_threshold, 1000, "MuxClient child resume threshold was not capped to its buffer limit");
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
    twfRequire(settings != NULL, "failed to create invalid MuxClient resume-threshold settings");
    node.node_settings_json = settings;
    twfRequire(muxclientTunnelCreate(&node) == NULL, "zero MuxClient child resume threshold was accepted");
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":100,\"max-children\":9}");
    twfRequire(settings != NULL, "failed to create explicit MuxClient max-children settings");
    node.node_settings_json = settings;
    mux                     = muxclientTunnelCreate(&node);
    twfRequire(mux != NULL, "valid MuxClient max-children setting was rejected");
    ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->max_children, 9, "MuxClient max-children override was not preserved");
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

static void caseDetachedBorrowedLocalFinishReleasesAccounting(void)
{
    twfSetCase("MuxClient detached borrowed child Finish releases residual accounting");

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 64);
    queueTwoPausedClientPayloads(&fixture, 11, 29);

    muxclient_tstate_t *ts = tunnelGetState(fixture.mux);
    lineRef(fixture.parent_l);
    muxclientTunnelDownStreamFinish(fixture.mux, fixture.parent_l);
    lineUnref(fixture.parent_l);
    fixture.parent_l = NULL;

    muxclientTunnelUpStreamFinish(fixture.mux, fixture.child_l);

    twfRequire(lineIsAlive(fixture.child_l), "MuxClient destroyed its borrowed child on local Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "detached local Finish forwarded residual Payload");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "detached local Finish reflected Finish toward its sender");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 0, "detached local Finish retained borrowed count");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       0,
                       "detached local Finish retained borrowed charge");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "detached local Finish retained MuxClient state");

    muxclientTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    fixtureTeardown(&fixture);
}

static line_t *createClientParent(muxclient_fixture_t *fixture)
{
    line_t *parent_l = twfLinePoolCreateLine(&fixture->lines);
    muxclientLinestateInitialize(fixture->mux, lineGetState(parent_l, fixture->mux), parent_l, false, 0);
    muxclientRegisterParent(tunnelGetState(fixture->mux), lineGetState(parent_l, fixture->mux));
    return parent_l;
}

static line_t *createClientChildOnParent(muxclient_fixture_t *fixture, line_t *parent_l, mux_cid_t cid,
                                         uint32_t queued_payload_bytes)
{
    line_t             *child_l   = twfLinePoolCreateLine(&fixture->lines);
    muxclient_lstate_t *parent_ls = lineGetState(parent_l, fixture->mux);
    muxclient_lstate_t *child_ls  = lineGetState(child_l, fixture->mux);
    muxclientLinestateInitialize(fixture->mux, child_ls, child_l, true, cid);
    child_ls->paused          = true;
    child_ls->open_frame_submitted = true;
    muxclientJoinConnection(parent_ls, child_ls);
    twfRequire(muxclientQueueChildPayload(fixture->mux,
                                          parent_l,
                                          tunnelGetState(fixture->mux),
                                          parent_ls,
                                          child_ls,
                                          makePatternPayload(fixture, queued_payload_bytes)),
               "failed to queue a detached-limit MuxClient child");
    return child_l;
}

static void detachClientParent(muxclient_fixture_t *fixture, line_t *parent_l)
{
    lineRef(parent_l);
    muxclientTunnelDownStreamFinish(fixture->mux, parent_l);
    twfRequire(! lineIsAlive(parent_l), "MuxClient did not destroy an owned detached-limit parent");
    twfRequireLineStateZeroed(parent_l, fixture->mux, "detached-limit parent state survived parent loss");
    lineUnref(parent_l);
}

static void runMuxclientDetachedAggregateLimitCase(bool unlimited_bytes, bool count_limit)
{
    const char *case_name = count_limit       ? "MuxClient detached count limit aborts only the new borrowed child"
                            : unlimited_bytes ? "MuxClient detached byte limit zero retains both borrowed children"
                                              : "MuxClient detached byte limit aborts only the new borrowed child";
    twfSetCase(case_name);

    enum
    {
        kOlderBytes = 23,
        kNewBytes   = 31
    };

    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, kOlderBytes + kNewBytes);

    muxclient_tstate_t *ts       = tunnelGetState(fixture.mux);
    muxclient_lstate_t *older_ls = lineGetState(fixture.child_l, fixture.mux);
    older_ls->paused             = true;
    older_ls->open_frame_submitted = true;
    twfRequire(muxclientQueueChildPayload(fixture.mux,
                                          fixture.parent_l,
                                          ts,
                                          lineGetState(fixture.parent_l, fixture.mux),
                                          older_ls,
                                          makePatternPayload(&fixture, kOlderBytes)),
               "failed to queue the older detached MuxClient child");

    line_t *older_parent = fixture.parent_l;
    detachClientParent(&fixture, older_parent);
    fixture.parent_l          = NULL;
    const size_t entry_charge = pooledBufferCharge(fixture.env.pool, true);
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 1, "older detached MuxClient child was not retained");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       entry_charge,
                       "older detached MuxClient allocation charge was not retained");

    line_t *new_parent = createClientParent(&fixture);
    line_t *new_child  = createClientChildOnParent(&fixture, new_parent, kTestChildCid + 1U, kNewBytes);

    twfRequire(entry_charge <= UINT32_MAX / 2U, "test detached charge limit is not representable");
    ts->detached_buffer_limit =
        count_limit || unlimited_bytes ? kMuxDetachedLimitUnlimited : (uint32_t) (2U * entry_charge);
    ts->detached_child_limit = count_limit ? 2 : kMuxDetachedLimitUnlimited;
    detachClientParent(&fixture, new_parent);

    muxclient_lstate_t *new_ls = lineGetState(new_child, fixture.mux);
    if (unlimited_bytes)
    {
        twfRequire(new_ls->close_state == kMuxClientChildCloseParentGoneDraining,
                   "zero detached byte limit rejected the new child");
        twfRequireEqualU32(ts->worker_states[0].detached_child_count, 2, "zero detached byte limit lost a child");
        requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                           2U * entry_charge,
                           "zero detached byte limit lost retained-charge accounting");
        muxclientTunnelUpStreamResume(fixture.mux, new_child);
        twfRequireLineStateZeroed(new_child, fixture.mux, "unlimited detached child did not drain normally");
    }
    else
    {
        twfRequireLineStateZeroed(new_child, fixture.mux, "detached aggregate limit retained the rejected child");
        twfRequireEqualU32(
            ts->worker_states[0].detached_child_count, 1, "detached aggregate limit removed the older child");
        requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                           entry_charge,
                           "detached aggregate limit changed the older child's retained charge");
    }

    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "older detached child did not drain after rejection");
    twfRequireEqualU32(
        ts->worker_states[0].detached_child_count, 0, "MuxClient detached count survived aggregate-limit drain");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       0,
                       "MuxClient detached charge survived aggregate-limit drain");
    twfRequire(lineIsAlive(new_child), "MuxClient destroyed a borrowed rejected or drained child");

    lineDestroy(new_child);
    fixtureTeardown(&fixture);
}

static tunnel_t *g_reentrant_pause_client_mux = NULL;

static void pauseClientChildAfterFirstPayload(tunnel_t *prev, line_t *child_l, sbuf_t *buf)
{
    twfPrevPayload(prev, child_l, buf);
    if (g_reentrant_pause_client_mux != NULL)
    {
        tunnel_t *mux                = g_reentrant_pause_client_mux;
        g_reentrant_pause_client_mux = NULL;
        muxclientTunnelUpStreamPause(mux, child_l);
    }
}

static void runMuxclientReentrantPauseCase(bool parent_loss)
{
    twfSetCase(parent_loss ? "MuxClient detached drain stops on a re-entrant child Pause"
                           : "MuxClient attached peer-Close drain stops on a re-entrant child Pause");

    enum
    {
        kFirst  = 17,
        kSecond = 37
    };
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, kFirst + kSecond);
    queueTwoPausedClientPayloads(&fixture, kFirst, kSecond);

    muxclient_tstate_t *ts           = tunnelGetState(fixture.mux);
    muxclient_lstate_t *child_ls     = lineGetState(fixture.child_l, fixture.mux);
    const size_t        entry_charge = pooledBufferCharge(fixture.env.pool, true);
    child_ls->paused                 = false;
    fixture.prev->fnPayloadD         = pauseClientChildAfterFirstPayload;
    g_reentrant_pause_client_mux     = fixture.mux;

    if (parent_loss)
    {
        lineRef(fixture.parent_l);
        muxclientTunnelDownStreamFinish(fixture.mux, fixture.parent_l);
        lineUnref(fixture.parent_l);
        fixture.parent_l = NULL;
        requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                           entry_charge,
                           "re-entrant detached Pause corrupted residual charge accounting");
        requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                           entry_charge,
                           "re-entrant detached Pause corrupted child charge accounting");
        twfRequireEqualU32(
            ts->worker_states[0].detached_child_count, 1, "re-entrant detached Pause lost child accounting");
    }
    else
    {
        muxclientTunnelDownStreamPayload(
            fixture.mux, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagClose, kTestChildCid));
        muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
        requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                           entry_charge,
                           "re-entrant attached Pause corrupted parent charge accounting");
        requireEqualCharge(bufferqueueGetCharge(&child_ls->pending_child_data),
                           entry_charge,
                           "re-entrant attached Pause corrupted child charge accounting");
        twfRequire(child_ls->parent == parent_ls, "re-entrant attached Pause detached the terminal child early");
    }

    twfRequireEqualU32(fixture.trace.prev_payload, 1, "re-entrant Pause did not stop after the first MuxClient buffer");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "re-entrant Pause allowed early MuxClient Finish");
    twfRequire(child_ls->paused, "re-entrant MuxClient Pause was not retained");
    twfRequireEqualU32((uint32_t) bufferqueueGetLength(&child_ls->pending_child_data),
                       kSecond,
                       "re-entrant MuxClient Pause lost the second queued buffer");

    fixture.prev->fnPayloadD = twfPrevPayload;
    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);

    twfRequireEqualU32(fixture.trace.prev_payload, 2, "later genuine Resume did not drain the second buffer");
    twfRequireEqualU32(
        fixture.trace.prev_payload_bytes, kFirst + kSecond, "re-entrant MuxClient drain lost FIFO bytes");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "re-entrant MuxClient drain did not finish exactly once");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "re-entrant MuxClient drain retained child state");
    if (parent_loss)
    {
        twfRequireEqualU32(
            ts->worker_states[0].detached_child_count, 0, "detached re-entrant drain retained child accounting");
        requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                           0,
                           "detached re-entrant drain retained charge accounting");
    }

    fixtureTeardown(&fixture);
}

static void caseQuiescenceDropsPayload(bool parent_input, bool paused)
{
    twfSetCase("MuxClient discards final neighbour payload after worker quiescence");
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    muxclient_lstate_t *child_ls  = lineGetState(fixture.child_l, fixture.mux);
    muxclient_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    child_ls->paused              = paused;
    muxclientTunnelOnWorkerQuiesce(fixture.mux, 0, wwLifecycleProcessShutdown());

    // A neighbour can synchronously flush final bytes before propagating Finish.
    if (parent_input)
    {
        sendParsedTinyClientData(&fixture, 1);
        sendParsedTinyClientData(&fixture, 1);
        muxclientTunnelDownStreamPayload(
            fixture.mux, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagFlowPause, kTestChildCid));
        muxclientTunnelDownStreamPayload(
            fixture.mux, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagFlowResume, kTestChildCid));
        muxclientTunnelDownStreamPayload(
            fixture.mux, fixture.parent_l, makeControlFrame(&fixture, kMuxFlagClose, kTestChildCid));
    }
    else
    {
        muxclientTunnelUpStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, 1));
    }

    twfRequireEqualU32(fixture.trace.len, 0, "quiesced payload emitted MUX callbacks");
    twfRequire(child_ls->l == fixture.child_l && child_ls->parent == parent_ls,
               "quiesced payload changed child membership before Finish");
    twfRequire(! child_ls->open_frame_submitted && ! child_ls->child_flow.peer_flow_paused &&
                   child_ls->paused == paused,
               "quiesced payload changed wire or flow-control state");
    requireEqualCharge(
        bufferqueueGetCharge(&child_ls->pending_child_data), 0, "quiesced payload retained child charge");
    requireEqualCharge(bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge,
                       0,
                       "quiesced payload retained parent charge");
    twfRequire(splicestreamLength(parent_ls->parent_state->read_stream) == 0 &&
                   bufferqueueGetEntryCount(&child_ls->pending_child_data) == 0,
               "quiesced payload retained input buffers");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

static void caseDetachedBorrowedChildSurvivesWorkerStop(bool empty)
{
    twfSetCase("MuxClient worker stop preserves detached borrowed state for later owner Finish");
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 64);
    muxclient_lstate_t *child_ls = lineGetState(fixture.child_l, fixture.mux);
    muxclient_tstate_t *ts       = tunnelGetState(fixture.mux);
    child_ls->paused             = true;
    if (! empty)
    {
        sbuf_t *buf = bufferpoolGetLargeBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        twfRequire(muxclientQueueChildPayload(fixture.mux, fixture.parent_l, ts, child_ls->parent, child_ls, buf),
                   "failed to queue detached test data");
    }
    muxclientTunnelDownStreamFinish(fixture.mux, fixture.parent_l);
    fixture.parent_l = NULL;
    size_t charge    = bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge;
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 1, "parent loss did not register detached child");
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    muxclientTunnelOnWorkerQuiesce(fixture.mux, 0, wwLifecycleProcessShutdown());
    muxclientTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    muxclientTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    twfRequire(lineIsAlive(fixture.child_l), "MUX destroyed a detached borrowed line");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 1, "worker stop lost borrowed accounting");
    requireEqualCharge(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge,
                       charge,
                       "worker stop changed detached charge");
    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);
    muxclientTunnelUpStreamFinish(fixture.mux, fixture.child_l);
    twfRequireEqualU32(fixture.trace.len, 0, "shutdown detached cleanup emitted a callback");
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 0, "source Finish retained detached count");
    requireEqualCharge(
        bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge, 0, "source Finish retained charge");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "source Finish retained MUX state");
    fixtureTeardown(&fixture);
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
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, LARGE_BUFFER_SIZE_RAM_HIGH);
    muxclient_lstate_t *child = lineGetState(fixture.child_l, fixture.mux);
    child->paused             = true;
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
            muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, batch);
            batch = NULL;
        }
    }
    twfRequire(lineIsAlive(fixture.child_l) && child->l != NULL, "pooled queue closed a valid child");
    twfRequire(bufferqueueGetEntryCount(&child->pending_child_data) == 48, "pooled queue lost frames");
    twfRequire(bufferqueueGetCharge(&child->pending_child_data) < 48 * (MEDIUM_BUFFER_SIZE_RAM_HIGH + 512),
               "paused queue did not replace large receive allocations with pooled storage");
    twfRequire(pooled_frame_count == 0, "pooled queue crossed Pause");
    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);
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
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 1);
    fixture.prev->fnPayloadD = directFrameSink;
    sbuf_t  *buf             = bufferpoolGetLargeBuffer(fixture.env.pool);
    uint8_t *raw             = sbufGetMutablePtr(buf);
    writeFrameHeader(raw, 4097, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < 4097; ++i)
        raw[kMuxFrameLength + i] = patternByte(i);
    sbufSetLength(buf, kMuxFrameLength + 4097);
    expected_forwarded_buffer = buf;
    muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, buf);
    twfRequire(expected_forwarded_buffer == NULL, "unpaused frame was held instead of forwarded");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static void caseFragmentedPausedFrameKeepsCarrierRemainder(void)
{
    twfSetCase("paused child keeps an incomplete frame in the parser and drains it on Resume before it ends");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_HIGH;
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 14097);
    muxclient_lstate_t *child   = lineGetState(fixture.child_l, fixture.mux);
    muxclient_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    child->paused               = true;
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
    muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, first);
    twfRequire(bufferqueueGetEntryCount(&child->pending_child_data) == 0 &&
                   splicestreamBodyBytes(parent->parent_state->read_stream) == first_bytes - kMuxFrameLength,
               "incomplete DATA body left the parser for the paused child queue");
    muxclientTunnelDownStreamPayload(fixture.mux, fixture.parent_l, second);
    twfRequire(fixture.trace.prev_payload == 0 && bufferqueueGetEntryCount(&child->pending_child_data) == 1 &&
                   bufferqueueGetLength(&child->pending_child_data) == 4097,
               "completed frame crossed Pause or was not retained as one entry");
    twfRequire(splicestreamBodyBytes(parent->parent_state->read_stream) == 10000,
               "incomplete DATA for the paused child left the parser");
    muxclientTunnelUpStreamResume(fixture.mux, fixture.child_l);
    twfRequire(fixture.trace.prev_payload_bytes == 14097 && bufferqueueGetCharge(&child->pending_child_data) == 0 &&
                   splicestreamBodyBytes(parent->parent_state->read_stream) == 0,
               "Resume did not drain retained and kept bytes before frame completion");
    for (uint32_t i = 0; i < 14097; ++i)
        twfRequire(fixture.capture[i] == (i < 4097 ? (uint8_t) i : 'x'), "fragment drain changed FIFO bytes");
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static tunnel_t *strict_mux;
static bool      strict_paused;
static bool      strict_pause_next;

static void strictParentPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(! strict_paused, "parent received Payload after Pause and before Resume");
    twfNextPayload(t, l, buf);
    if (strict_pause_next)
    {
        strict_pause_next = false;
        strict_paused     = true;
        muxclientTunnelDownStreamPause(strict_mux, l);
    }
}

static void caseStrictParentPause(void)
{
    twfSetCase("all parent output obeys strict Pause and drains in FIFO order");
    muxclient_fixture_t fixture;
    fixtureSetup(&fixture, 4096);
    strict_mux                 = fixture.mux;
    strict_paused              = false;
    strict_pause_next          = true;
    fixture.next->fnPayloadU   = strictParentPayload;
    muxclient_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    muxclientTunnelUpStreamPayload(fixture.mux, fixture.child_l, makePatternPayload(&fixture, 1));
    line_t *sibling = createPausedClientChild(&fixture, parent, 8);
    ((muxclient_lstate_t *) lineGetState(sibling, fixture.mux))->open_frame_submitted = false;
    muxclientTunnelUpStreamPayload(fixture.mux, sibling, makePatternPayload(&fixture, 2));
    twfRequire(muxclientSendControlFrame(
                   fixture.mux, fixture.parent_l, parent, fixture.child_l, kTestChildCid, kMuxFlagFlowPause),
               "control submission failed");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "output crossed transport Pause");
    strict_paused = false;
    muxclientTunnelDownStreamResume(fixture.mux, fixture.parent_l);
    twfRequireEqualU32(fixture.trace.next_payload, 4, "Resume did not drain all output");
    frame_view_t frames[8];
    uint32_t     count = parseFrames(fixture.capture, fixture.trace.capture_len, frames, 8);
    twfRequire(count == 6 && frames[2].flags == kMuxFlagOpen && frames[2].cid == 8 && frames[3].flags == kMuxFlagData &&
                   frames[4].flags == kMuxFlagFlowPause && frames[4].cid == 8 && frames[5].flags == kMuxFlagFlowPause &&
                   frames[5].cid == kTestChildCid,
               "retained frames lost FIFO order");
    destroySurvivingClientChild(&fixture, sibling);
    fixtureTeardown(&fixture);
}

#define MUX_OUTPUT_CLIENT
#include "mux_parent_output_cases.h"

int main(void)
{
    runParentOutputCases();
    caseStrictParentPause();
    caseFragmentedPausedFrameKeepsCarrierRemainder();
    caseUnpausedFrameKeepsReceiveAllocation();
    casePooledRetainedFrames(false);
    casePooledRetainedFrames(true);
    caseQuiescenceDropsPayload(false, false);
    caseQuiescenceDropsPayload(true, false);
    caseQuiescenceDropsPayload(true, true);
    caseDetachedBorrowedChildSurvivesWorkerStop(false);
    caseDetachedBorrowedChildSurvivesWorkerStop(true);
    caseUpstreamFraming(kMuxMaxDataFrameLength, 1, "a payload exactly at the per-frame limit stays one frame");
    caseUpstreamFraming(kMuxMaxDataFrameLength + 1U, 2, "a payload one byte over the limit becomes two frames");
    caseUpstreamFraming((3U * kMuxMaxDataFrameLength) - 5U, 3, "a payload spanning three frames is fragmented");

    caseCoalescedDataStream(false, false);
    caseCoalescedDataStream(true, false);
    caseCoalescedDataStream(true, true);
    caseUpstreamFraming(0, 1, "an empty child payload produces one Data frame");
    caseLargeCompleteBatchIsDrained();
    caseReentrantParentCloseReturnsImmediately();
    caseParentBufferLimitClosesActualLargestQueue();
    caseParentBufferLimitCanBeDisabled();
    caseParsedTinyFrameUsesAllocationCharge(1, "MuxClient charges parsed one-byte Data and closes at the charge limit");
    caseParsedTinyFrameTransfersToDetachedAccounting();
    caseQueueLimitClosesOnlyClientChild();
    caseConfiguredResumeThresholdControlsFlowResume();
    casePeerCloseWaitsForResume();
    casePeerCloseDropsLateFramesAndKeepsSiblingProgress();
    caseParentLossDetachesAndDrainsBorrowedChild();
    caseParentLossRetainsPausedEmptyBorrowedChild();
    caseDetachedConfiguration();
    caseDetachedBorrowedLocalFinishReleasesAccounting();
    runMuxclientDetachedAggregateLimitCase(false, false);
    runMuxclientDetachedAggregateLimitCase(true, false);
    runMuxclientDetachedAggregateLimitCase(false, true);
    runMuxclientReentrantPauseCase(true);
    runMuxclientReentrantPauseCase(false);

    printf("muxclient_frame_encoding_test: all cases passed\n");
    return 0;
}
