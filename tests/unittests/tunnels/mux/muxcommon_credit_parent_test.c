/*
 * CTest: waterwall.muxcommon_credit_parent_unit
 * A real worker loop and pooled lines drive the shared engine in client
 * orientation. The previous neighbor owns each application line. The fake
 * carrier captures ordered output and can return frames synchronously. A
 * wrapped monotonic clock drives real timer dispatch without sleeping.
 *
 * Check protected credit, fixed and adaptive working windows, first-frame
 * boundaries, terminal lifetimes, sparse progress and timeout. No socket timing
 * or host throughput assumptions enter these checks.
 */
#include "MuxCommon/credit/parent.h"
#include "MuxCommon/credit/wire.h"
#include "MuxCommon/mux_limits.h"

#include "bufio/buffer_stream.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "wloop_internal.h"

enum
{
    kFloor      = 16U * 1024U,
    kWindow     = 1024U * 1024U,
    kPadding    = 32,
    kLocalSlots = 4,
};

typedef struct
{
    mux_cid_t        cid;
    mux_child_flow_t flow;
    buffer_queue_t   queue;
} app_state_t;

typedef struct
{
    twf_worker_env_t     env;
    twf_trace_t          trace;
    twf_payload_gate_t   gate;
    tunnel_t            *owner, *mux, *carrier;
    line_t              *parent;
    line_t              *app[kLocalSlots + 1];
    size_t               sent[kLocalSlots + 1], observed[kLocalSlots + 1], delivered;
    mux_credit_worker_t  worker;
    mux_credit_parent_t *credit;
    mux_credit_params_t  local;
    mux_parent_output_t  output;
    buffer_stream_t      capture;
    buffer_budget_t      inbound;
    mux_pressure_t       pressure;
    node_t               node;
    mux_cid_t            opening;
    bool                 reply, pause_in_sink, hold_after_write, expect_loss;
    unsigned             idle_calls;
} engine_fixture_t;

static engine_fixture_t   f;
static unsigned long long now_us;

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return now_us;
}

static void advanceClock(uint32_t ms)
{
    now_us += (uint64_t) ms * 1000;
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not run the mux deadline");
}

static sbuf_t *makeBuffer(uint32_t bytes)
{
    sbuf_t *buf = bufferpoolGetBestFit(f.env.pool, bytes, kPadding);
    sbufSetLength(buf, bytes);
    return buf;
}

static input_result_t receiveCarrier(tunnel_t *t, line_t *parent, input_t *input)
{
    twfRequire(t == f.mux && parent == f.parent, "received input on the wrong carrier");
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    return muxCreditReceive(f.credit, stream);
}

static void receiveFrame(mux_cid_t cid, uint8_t flag, uint32_t value)
{
    const uint32_t bytes = flag == kMuxFlagData ? value : flag == kMuxFlagRelease ? kMuxReleaseLength : 0;
    sbuf_t        *buf   = makeBuffer(bytes);
    if (flag == kMuxFlagRelease)
        muxEncodeRelease(sbufGetMutablePtr(buf), value);
    else if (bytes != 0)
        memorySet(sbufGetMutablePtr(buf), 0x7b, bytes);
    muxMakeMuxFrame(buf, cid, flag);
    tunnelPrevDownstreamPayload(f.carrier, f.parent, buf);
}

static input_result_t captureCarrier(tunnel_t *t, line_t *parent, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == f.carrier && parent == f.parent &&
                   (! tunnelConsumerPaused(f.mux, f.parent, true) || tunnelInputReleasing(t, parent, true)),
               "carrier callback ignored transport pressure or used a different line");
    // The mock peer needs only bytes. Keep real carrier input in WW.
    bufferstreamPush(&f.capture, sbufEnsureOrdinary(f.env.pool, buf));
    if (f.hold_after_write)
    {
        f.hold_after_write = false;
        tunnelHoldPressure(t, parent, true);
    }
    if (f.reply)
    {
        f.reply = false;
        // Both replies are legal during the first DATA handoff, before send returns.
        receiveFrame(1, kMuxFlagRelease, 1);
        receiveFrame(1, kMuxFlagData, 3);
    }
    return kInputReady;
}

static uint8_t pattern(mux_cid_t cid, size_t offset)
{
    return (uint8_t) (cid + 97U * offset + (offset >> 8));
}

static void produce(mux_cid_t cid, uint32_t bytes)
{
    twfRequire(f.app[cid] != NULL, "test attempted a late send on a retired line");
    sbuf_t *buf = makeBuffer(bytes);
    for (uint32_t i = 0; i < bytes; ++i)
        sbufGetMutablePtr(buf)[i] = pattern(cid, f.sent[cid] + i);
    f.sent[cid] += bytes;
    muxCreditSend(f.credit, cid, buf);
}

static mux_frame_t capturedHeader(void)
{
    uint8_t header[kMuxFrameLength];
    twfRequire(bufferstreamGetLength(&f.capture) >= sizeof(header), "missing output header");
    bufferstreamCopyBytesAt(&f.capture, 0, header, sizeof(header));
    mux_frame_t frame;
    twfRequire(muxInspectHeader(header, &frame) == kMuxPeekReady && muxCreditFrameValid(&frame),
               "malformed output frame");
    return frame;
}

static void expectFrame(mux_cid_t cid, uint8_t flag, uint32_t value)
{
    const mux_frame_t frame = capturedHeader();
    twfRequireEqualU32(frame.cid, cid, "carrier output reached the wrong CID");
    twfRequireEqualU32(frame.flags, flag, "frame order changed");
    const size_t size = kMuxFrameLength + frame.length;
    twfRequire(bufferstreamGetLength(&f.capture) >= size, "carrier received a partial frame");
    sbuf_t        *wire = bufferstreamReadExact(&f.capture, size);
    const uint8_t *body = sbufGetRawPtr(wire) + kMuxFrameLength;
    if (flag == kMuxFlagRelease)
        twfRequire(muxDecodeRelease(body) == value, "incorrect cumulative offset");
    else if (flag == kMuxFlagData)
    {
        twfRequireEqualU32(frame.length, value, "DATA split at the wrong offset");
        for (uint32_t i = 0; i < frame.length; ++i)
            twfRequire(body[i] == pattern(cid, f.observed[cid] + i), "corrupted or repeated DATA");
        f.observed[cid] += frame.length;
    }
    else
        twfRequire(value == 0, "unexpected control value");
    bufferpoolReuseBuffer(f.env.pool, wire);
}

static void expectQuiet(void)
{
    twfRequire(bufferstreamIsEmpty(&f.capture), "unexpected wire bytes");
}

static input_result_t sink(tunnel_t *t, line_t *child, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    twfRequire(t == f.owner && child == f.app[1], "payload reached a different child");
    const size_t bytes = sbufGetLength(buf);
    twfRequire(bytes && ! sbufIsSplice(buf), "ordinary input delivered an empty or pipe-backed body");
    for (size_t i = 0; i < bytes; ++i)
        twfRequire(sbufGetRawPtr(buf)[i] == 0x7b, "blocked delivery changed the payload");
    f.delivered += bytes;
    lineReuseBuffer(child, buf);
    if (f.pause_in_sink)
    {
        f.pause_in_sink = false;
        tunnelHoldPressure(f.owner, f.app[1], false);
    }
    return kInputReady;
}

static void ownerFinish(tunnel_t *t, line_t *child)
{
    twfRequire(t == f.owner, "peer Finish went to the wrong side");
    twfRequireLineStateZeroed(child, f.mux, "owner-facing Finish preceded application detach");
}

static void releaseChild(tunnel_t *t, line_t *child)
{
    app_state_t *state = lineGetState(child, t);
    bufferqueueDestroy(&state->queue);
    lineZeroState(state, sizeof(*state));
}

static void detach(line_t *child, bool notify_owner, bool failed)
{
    app_state_t    *state = lineGetState(child, f.mux);
    const mux_cid_t cid   = state->cid;
    twfRequire(cid && f.app[cid] == child, "double child close");
    muxCreditDetach(f.credit, cid, notify_owner);
    f.app[cid] = NULL;
    if (failed)
        tunnelFailLine(f.mux, child);
    else if (notify_owner)
        tunnelCloseFrom(f.mux, child);
    muxCreditPump(f.credit);
}

static void peerClose(tunnel_t *t, line_t *child, bool failed)
{
    twfRequire(t == f.mux, "wrong mux notified the application");
    detach(child, true, failed);
}

static void receiveFinish(tunnel_t *t, line_t *child)
{
    twfRequire(t == f.mux, "wrong application participant");
    detach(child, false, false);
}

static void localFinish(mux_cid_t cid)
{
    line_t *child = f.app[cid];
    lineRef(child);
    tunnelCloseFrom(f.owner, child);
    twfRequire(! lineIsAlive(child), "application death waited for protocol credit");
    twfRequireLineStateZeroed(child, f.mux, "detached session kept application state");
    twfRequireOwnedLineReclaimed(child, "application Finish");
    /* An empty stream submits Open and Close on a different line. Allow
     * the first write's feedback before the second control is taken. */
    if (! f.output.pumping)
        discard wloopProcessEvents(f.env.loop, 0);
}

static void releaseParent(tunnel_t *t, line_t *parent)
{
    twfRequire(t == f.mux && parent == f.parent, "wrong parent retired");
    muxCreditDestroy(f.credit);
    muxParentOutputDestroy(&f.output);
    f.credit = NULL;
    f.parent = NULL;
}

static void cleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard reason;
    if (line == f.parent)
        releaseParent(t, line);
    else
        releaseChild(t, line);
}

static void loseParent(tunnel_t *t, line_t *parent)
{
    twfRequire(t == f.mux && parent == f.parent && f.expect_loss, "unexpected parent loss");
    f.expect_loss = false;
    tunnelCloseFrom(t, parent);
}

static void parentIdle(tunnel_t *t, line_t *parent)
{
    twfRequire(t == f.mux && parent == f.parent && ! muxCreditCount(f.credit), "wrong carrier became idle");
    ++f.idle_calls;
}

static void attachChild(tunnel_t *t, line_t *child)
{
    const mux_cid_t cid   = f.opening;
    app_state_t    *state = lineGetState(child, t);
    state->cid            = cid;
    bufferqueueInitEmpty(&state->queue);
    bufferqueueAttachBudget(&state->queue, &f.inbound);
    muxCreditAttach(f.credit, cid, child, &state->flow, &state->queue);
    muxCreditObserve(f.credit, cid);
    muxChildFlowSync(t, child, &state->flow, true, kMuxChildrenTowardPrev);
}

static void protocolProgress(tunnel_t *t, line_t *line)
{
    if (line == f.parent)
        muxCreditParentProgress(f.credit);
    else
    {
        app_state_t *state = lineGetState(line, t);
        muxCreditChildProgress(f.credit, state->cid);
    }
}

static void setupEngine(bool adaptive, mux_memory_budget_t *budget)
{
    memoryZero(&f, sizeof(f));
    now_us = 1000000000;
    twfWorkerEnvSetup(&f.env, 128U * 1024U, kPadding);
    f.node.type                  = (char *) "MuxFixture";
    f.node.required_padding_left = kPadding;
    f.mux                        = tunnelCreate(&f.node, 0, sizeof(app_state_t));
    twfRequire(f.mux != NULL, "mux fixture tunnel allocation failed");
    f.owner               = twfCreatePrevTunnel(&f.trace);
    f.carrier             = twfCreateNextTunnel(&f.trace);
    f.owner->fnPayloadD   = sink;
    f.owner->fnFinishD    = ownerFinish;
    f.carrier->fnPayloadU = captureCarrier;
    tunnelBind(f.owner, f.mux);
    tunnelBind(f.mux, f.carrier);
    f.mux->onLineCleanup = cleanup;
    f.mux->onProtocolProgress = protocolProgress;
    f.mux->fnInitU = attachChild;
    f.mux->fnPayloadD         = receiveCarrier;
    f.mux->fnFinishU = receiveFinish;
    discard twfChainCreate((tunnel_t *[]) {f.owner, f.mux, f.carrier}, 3, false);
    f.parent = lineCreateForTunnel(f.mux, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.parent), IP_PROTO_TCP);
    tunnelNextUpstreamInit(f.mux, f.parent);
    bufferstreamInitEmpty(&f.capture, f.env.pool, 0);
    f.output = (mux_parent_output_t) {.owner = f.mux, .carrier = f.parent, .upstream = true};
    bufferbudgetInit(&f.inbound, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    const mux_credit_config_t config = {
        .worker           = &f.worker,
        .memory_budget    = budget,
        .output           = &f.output,
        .pressure         = &f.pressure,
        .orientation      = kMuxChildrenTowardPrev,
        .slots            = kLocalSlots,
        .child_limit      = 4U * kWindow,
        .parent_limit     = 8U * kWindow,
        .resume_threshold = kFloor,
        .write_limit      = kMuxDefaultParentWriteLimit,
        .adaptive_window  = adaptive,
        .close            = peerClose,
        .loss             = loseParent,
        .idle             = parentIdle,
    };
    f.credit = muxCreditCreate(f.mux, f.parent, &config);
    twfRequire(f.credit != NULL, "engine refused local geometry");
    muxCreditStart(f.credit);
    twfRequire(bufferstreamGetLength(&f.capture) == kMuxCreditPrefaceLength, "wrong initial offer size");
    sbuf_t *offer = bufferstreamFullRead(&f.capture);
    twfRequire(muxInspectCreditPreface(sbufGetRawPtr(offer), sbufGetLength(offer), &f.local) == kMuxPeekReady &&
                   muxCreditValidate(&f.local) && f.local.slots == kLocalSlots && ! muxCreditReady(f.credit),
               "missing initial offer or premature readiness");
    bufferpoolReuseBuffer(f.env.pool, offer);
}

static void setupWithWindow(bool adaptive)
{
    setupEngine(adaptive, NULL);
}

static void setup(void)
{
    setupWithWindow(false);
}

static void negotiateWindow(uint32_t slots, uint32_t child)
{
    const mux_credit_params_t peer = {slots, kFloor, child, child + (slots - 1U) * kFloor};
    uint8_t                   wire[kMuxCreditPrefaceLength];
    muxEncodeCreditPreface(wire, &peer);
    for (size_t i = 0; i < sizeof(wire); ++i)
    {
        twfRequire(! muxCreditReady(f.credit), "accepted an incomplete offer");
        expectQuiet();
        sbuf_t *part = makeBuffer(1);
        sbufWriteUI8(part, wire[i]);
        tunnelPrevDownstreamPayload(f.carrier, f.parent, part);
    }
    twfRequire(muxCreditReady(f.credit), "complete peer preface did not open the carrier");
}

static void negotiate(uint32_t slots)
{
    negotiateWindow(slots, kWindow);
}

static app_state_t *attach(mux_cid_t cid)
{
    twfRequire(muxCreditCanAttach(f.credit), "available slot was not selectable");
    f.opening     = cid;
    line_t *child = lineCreateForTunnel(f.owner, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child), IP_PROTO_TCP);
    f.app[cid]    = child;
    tunnelNextUpstreamInit(f.owner, child);
    f.opening = 0;
    return lineGetState(child, f.mux);
}

static void teardown(void)
{
    expectQuiet();
    twfRequire(! f.expect_loss && (! f.parent || muxOutputCharge(&f.output) == 0) &&
                   bufferbudgetGetUsage(&f.inbound).charge == 0,
               "parent retained queued work or missed the expected loss");
    if (f.credit)
    {
        twfRequire(muxCreditCount(f.credit) == 0, "wire session survived both DONEs");
        tunnelCloseFrom(f.mux, f.parent);
    }
    twfBeginWorkerQuiesce(&f.env.worker);
    muxCreditQuiesce(&f.worker);
    twfDrainWorkerDispatch(&f.env.worker);
    twfRequire(! f.worker.parents && ! f.worker.due_head && ! f.worker.due_tail && ! f.worker.timer,
               "engine left a worker callback armed");
    bufferstreamDestroy(&f.capture);
    twfChainDestroy(f.mux->chain);
    tunnelDestroy(f.carrier);
    tunnelDestroy(f.mux);
    tunnelDestroy(f.owner);
    twfWorkerEnvTeardown(&f.env);
}

static void completeClose(mux_cid_t cid)
{
    expectFrame(cid, kMuxFlagClose, 0);
    uint32_t before = muxCreditCount(f.credit);
    receiveFrame(cid, kMuxFlagClose, 0);
    expectFrame(cid, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(f.credit) == before, "slot freed before peer DONE");
    receiveFrame(cid, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(f.credit) == before - 1U, "peer DONE failed to free exactly one slot");
}

static void testProtectedOpenings(void)
{
    for (uint32_t gap = 1; gap <= 16; ++gap)
    {
        setup();
        app_state_t *bulk = attach(1);
        produce(1, kWindow - gap);
        twfRequire(tunnelConsumerPaused(f.owner, f.app[bulk->cid], true),
                   "producer stayed writable before negotiation");
        negotiate(3);
        expectFrame(1, kMuxFlagOpen, 0);
        expectFrame(1, kMuxFlagData, kWindow - gap);
        app_state_t *large = attach(2);
        attach(3);
        twfRequire(! muxCreditCanAttach(f.credit), "peer's smaller slot count was ignored");
        produce(2, kFloor + 32);
        twfRequire(tunnelConsumerPaused(f.owner, f.app[large->cid], true),
                   "unsent first frame did not stop its producer");
        // Even a single byte here would starve the oldest opening at the
        // exact-fit update below. CID 3 must still be able to use its floor.
        produce(1, 1);
        expectQuiet();
        produce(3, kFloor);
        expectFrame(3, kMuxFlagOpen, 0);
        expectFrame(3, kMuxFlagData, kFloor);
        // Return just short of the entire first frame twice. The second update is a duplicate.
        receiveFrame(1, kMuxFlagRelease, 31 - gap);
        receiveFrame(1, kMuxFlagRelease, 31 - gap);
        expectQuiet();
        receiveFrame(1, kMuxFlagRelease, 32 - gap);
        expectFrame(2, kMuxFlagOpen, 0);
        expectFrame(2, kMuxFlagData, kFloor + 32);

        // Only DONE refunds CID 2's 32 shared bytes. Reuse its slot with a fresh CID.
        localFinish(2);
        twfRequire(! muxCreditCanAttach(f.credit), "application detachment released a closing slot");
        completeClose(2);
        expectFrame(1, kMuxFlagData, 1);
        attach(4);
        produce(4, kFloor + 31);
        expectFrame(4, kMuxFlagOpen, 0);
        expectFrame(4, kMuxFlagData, kFloor + 31);
        for (mux_cid_t cid = 1; cid <= 4; ++cid)
            if (f.app[cid])
            {
                localFinish(cid);
                completeClose(cid);
            }
        teardown();
    }
}

#if WW_HAVE_SPLICE
static sbuf_t *makeSplitSplice(const uint8_t *bytes, uint32_t length, uint16_t prefix)
{
    const uint32_t body = length - prefix;
    sbuf_t        *buf  = twfTrackAcquired(testSpliceSourceBuffer(kPadding, body));
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], bytes + prefix, body) == body,
               "could not populate the private input pipe");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    memoryCopy(sbufShiftLeft(buf, prefix), bytes, prefix);
    return buf;
}

static void testSplitSplice(void)
{
    setup();
    f.mux->chain->supports_splice = true;
    negotiate(1);
    attach(1);
    produce(1, kWindow - 11);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, kWindow - 11);

    // The first credit-limited transfer takes a resident prefix and eight
    // pipe bytes. Only the pipe suffix survives application Finish.
    uint8_t bytes[4096];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = pattern(1, f.sent[1] + i);
    muxCreditSend(f.credit, 1, makeSplitSplice(bytes, sizeof(bytes), 3));
    expectFrame(1, kMuxFlagData, 11);
    localFinish(1);
    expectQuiet();
    // The exact credit needed for the suffix is 0x0ff5. Its two nonzero
    // bytes straddle the resident prefix and the private pipe.
    uint8_t release[kMuxReleaseLength];
    muxEncodeRelease(release, sizeof(bytes) - 11);
    sbuf_t *control = makeSplitSplice(release, sizeof(release), sizeof(release) - 1);
    muxMakeMuxFrame(control, 1, kMuxFlagRelease);
    tunnelPrevDownstreamPayload(f.carrier, f.parent, control);
    twfRequire(! tunnelInputBytes(f.mux, f.parent, false) && ! muxCreditAssemblyCharge(f.credit),
               "mixed RELEASE retained input after restoring credit");
    expectFrame(1, kMuxFlagData, sizeof(bytes) - 11);
    completeClose(1);
    teardown();
}
#endif

static void testIndependentFinish(void)
{
    setup();
    negotiate(1);
    app_state_t *app = attach(1);
    produce(1, kWindow + 37);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, kWindow);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true), "staged suffix did not stop the source");
    receiveFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagRelease, 37);
    expectQuiet();
    twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true), "RELEASE cleared peer pressure");
    receiveFrame(1, kMuxFlagFlowResume, 0);
    expectFrame(1, kMuxFlagData, 37);
    produce(1, 83); // A final callback after advisory Pause remains ordered.
    receiveFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagFlowResume, 0);
    expectQuiet();
    localFinish(1);
    twfRequire(! muxCreditCanAttach(f.credit), "closing slot disappeared with its application line");
    expectQuiet();
    receiveFrame(1, kMuxFlagRelease, 37 + 83);
    expectFrame(1, kMuxFlagData, 83);
    completeClose(1);
    attach(2);
    localFinish(2);
    expectFrame(2, kMuxFlagOpen, 0);
    completeClose(2);
    teardown();
}

static void testBothWritersPausedAtFinish(void)
{
    setup();
    negotiate(1);
    attach(1);
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);
    receiveFrame(1, kMuxFlagFlowPause, 0);
    tunnelHoldPressure(f.owner, f.app[1], false);
    expectFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagData, 5);
    produce(1, 17);
    localFinish(1);
    // Both endpoints can have unsent suffixes when their applications
    // disappear. Each must release its own brake so the peer can drain.
    expectFrame(1, kMuxFlagFlowResume, 0);
    expectFrame(1, kMuxFlagRelease, 5);
    expectQuiet();
    receiveFrame(1, kMuxFlagFlowResume, 0);
    expectFrame(1, kMuxFlagData, 17);
    completeClose(1);
    teardown();
}

static void testSharedWakeWithoutSuffix(void)
{
    setup();
    negotiate(2);
    attach(1);
    app_state_t *second = attach(2);
    produce(1, kWindow - 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, kWindow - 1);
    produce(2, kFloor + 1);
    expectFrame(2, kMuxFlagOpen, 0);
    expectFrame(2, kMuxFlagData, kFloor + 1);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[second->cid], true), "last shared byte did not hold the writer");
    receiveFrame(1, kMuxFlagRelease, 1);
    twfRequire(! tunnelConsumerPaused(f.owner, f.app[second->cid], true),
               "sibling release stranded a writer with no staged bytes");
    localFinish(1);
    completeClose(1);
    localFinish(2);
    completeClose(2);
    teardown();
}

// Window boundaries constrain the sum of emitted body lengths. Scheduling
// may choose smaller frames under contention.
static void expectDataBytes(mux_cid_t cid, uint32_t bytes)
{
    while (bytes)
    {
        if (bufferstreamIsEmpty(&f.capture))
            advanceClock(0); // A bounded pump must schedule its own next turn.
        const mux_frame_t frame = capturedHeader();
        twfRequire(frame.length && frame.length <= bytes,
                   "sender stopped short of its window or exceeded the expected credit");
        expectFrame(cid, kMuxFlagData, frame.length);
        bytes -= frame.length;
    }
    expectQuiet();
}

static void testFixedWindow(void)
{
    setup();
    negotiateWindow(1, 16 * kWindow);
    app_state_t *app = attach(1);
    produce(1, 6 * kWindow + 1);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true) && bufferstreamGetLength(&f.capture) < 3 * kWindow,
               "an inline pump ignored its byte budget or released an unsent suffix");
    twfRequire(muxParentOutputBusy(&f.output), "a direct Ping could overtake a deferred credit pump");
    expectFrame(1, kMuxFlagOpen, 0);
    expectDataBytes(1, 6 * kWindow + 1);
    twfRequire(! muxParentOutputBusy(&f.output), "a drained carrier still suppressed direct Ping");
    twfRequire(! tunnelConsumerPaused(f.owner, f.app[app->cid], true),
               "default sender used the adaptive starting window");
    localFinish(1);
    completeClose(1);
    teardown();
}

static void testAdaptiveWindow(void)
{
    const uint32_t initial = 4 * kWindow;
    const uint32_t half    = initial / 2;
    for (unsigned paused = 0; paused <= 1; ++paused)
    {
        setupWithWindow(true);
        negotiateWindow(1, 16 * kWindow);
        app_state_t *app = attach(1);
        produce(1, initial + half + 1);
        expectFrame(1, kMuxFlagOpen, 0);
        expectDataBytes(1, initial);
        twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true),
                   "adaptive window failed to stop a backlogged producer");
        if (paused)
            receiveFrame(1, kMuxFlagFlowPause, 0);
        advanceClock(10);
        receiveFrame(1, kMuxFlagRelease, half);
        if (paused)
        {
            expectQuiet();
            receiveFrame(1, kMuxFlagFlowResume, 0);
            // Only the released bytes fit. The peer pause prevented growth.
            expectDataBytes(1, half);
        }
        else
        {
            // All queued bytes now fit. Fill the new window to exactly 8 MiB
            // of debt, leaving the same one-byte suffix as the paused case.
            expectDataBytes(1, half + 1);
            twfRequire(! tunnelConsumerPaused(f.owner, f.app[app->cid], true),
                       "timely progress did not release the expanded window");
            produce(1, initial);
            expectDataBytes(1, initial - 1);
        }
        receiveFrame(1, kMuxFlagRelease, half);
        expectQuiet();
        twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true),
                   "duplicate progress granted a second window increase");
        receiveFrame(1, kMuxFlagRelease, half + 1);
        expectDataBytes(1, 1);
        twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true),
                   "full window resumed the source after the suffix drained");
        receiveFrame(1, kMuxFlagRelease, half + 2);
        twfRequire(! tunnelConsumerPaused(f.owner, f.app[app->cid], true), "available credit left the producer paused");
        localFinish(1);
        completeClose(1);
        teardown();
    }
}

static void testAdaptiveLatePayload(void)
{
    setupWithWindow(true);
    negotiateWindow(1, 16 * kWindow);
    app_state_t *app = attach(1);
    produce(1, 4 * kWindow);
    expectFrame(1, kMuxFlagOpen, 0);
    expectDataBytes(1, 4 * kWindow);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true), "exact window fill did not pause the writer");
    // A prior read can complete after the advisory Pause. A single
    // coalesced release must see the queued demand before starting a new round.
    produce(1, 3 * kWindow);
    expectQuiet();
    advanceClock(5);
    receiveFrame(1, kMuxFlagRelease, 2 * kWindow);
    expectDataBytes(1, 3 * kWindow);
    twfRequire(! tunnelConsumerPaused(f.owner, f.app[app->cid], true),
               "staged demand after an exact fit did not grow the window");
    localFinish(1);
    completeClose(1);
    teardown();
}

static void testAdaptivePauseAndResume(void)
{
    setupWithWindow(true);
    negotiateWindow(1, 16 * kWindow);
    app_state_t *app = attach(1);
    produce(1, 6 * kWindow);
    expectFrame(1, kMuxFlagOpen, 0);
    expectDataBytes(1, 4 * kWindow);
    receiveFrame(1, kMuxFlagRelease, 2 * kWindow);
    expectDataBytes(1, 2 * kWindow);
    produce(1, 2 * kWindow);
    expectDataBytes(1, 2 * kWindow);
    // Six MiB outstanding. A duplicate Pause must not count as a second
    // stall. The next distinct one halves W to four MiB without a refund.
    receiveFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagFlowResume, 0);
    twfRequire(! tunnelConsumerPaused(f.owner, f.app[app->cid], true),
               "duplicate peer Pause shrank the working window");
    receiveFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagFlowResume, 0);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true),
               "peer Resume bypassed outstanding debt after shrink");
    produce(1, 1);
    receiveFrame(1, kMuxFlagRelease, 4 * kWindow);
    expectQuiet();
    receiveFrame(1, kMuxFlagRelease, 4 * kWindow + 1);
    expectDataBytes(1, 1);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[app->cid], true),
               "consuming the only free byte resumed the producer");
    localFinish(1);
    completeClose(1);
    teardown();
}

static void testAdaptiveIdleRestart(void)
{
    const uint32_t burst = 4 * kWindow + 1;
    setupWithWindow(true);
    attach(1);
    produce(1, burst); // Attached before the peer's offer was known.
    negotiateWindow(1, 16 * kWindow);
    expectFrame(1, kMuxFlagOpen, 0);
    expectDataBytes(1, burst - 1);
    receiveFrame(1, kMuxFlagRelease, 2 * kWindow);
    expectDataBytes(1, 1);
    receiveFrame(1, kMuxFlagRelease, burst);
    advanceClock(29999);
    produce(1, burst);
    expectDataBytes(1, burst);
    receiveFrame(1, kMuxFlagRelease, 2 * burst);
    advanceClock(20000);
    receiveFrame(1, kMuxFlagRelease, 2 * burst); // A duplicate cannot refresh idle time.
    advanceClock(10000);
    produce(1, burst);
    expectDataBytes(1, burst - 1);
    receiveFrame(1, kMuxFlagRelease, 2 * burst + 1);
    expectDataBytes(1, 1);
    localFinish(1);
    completeClose(1);
    teardown();
}

static void testAdaptiveSharedWake(void)
{
    setupWithWindow(true);
    negotiateWindow(3, 5 * kWindow);
    app_state_t *limited = attach(1);
    attach(2);
    attach(3);
    produce(1, 4 * kWindow + 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectDataBytes(1, 4 * kWindow);
    // Exactly 1 MiB remains shared. CID 2 borrows one byte and CID 3 uses
    // the rest, leaving CIDs 1 and 3 each with one staged byte.
    produce(2, kFloor + 1);
    expectFrame(2, kMuxFlagOpen, 0);
    expectDataBytes(2, kFloor + 1);
    produce(3, kFloor + kWindow);
    expectFrame(3, kMuxFlagOpen, 0);
    expectDataBytes(3, kFloor + kWindow - 1);
    // CID 1 needs its own RELEASE. It must neither spend CID 2's returned
    // shared byte nor prevent CID 3 from observing the return.
    receiveFrame(2, kMuxFlagRelease, 1);
    expectDataBytes(3, 1);
    twfRequire(tunnelConsumerPaused(f.owner, f.app[limited->cid], true),
               "a sibling's progress cleared the working-window hold");
    receiveFrame(1, kMuxFlagRelease, 1);
    expectDataBytes(1, 1);
    for (mux_cid_t cid = 1; cid <= 3; ++cid)
    {
        localFinish(cid);
        completeClose(cid);
    }
    teardown();
}

static void testReentrantProgress(void)
{
    setup();
    negotiate(1);
    app_state_t *app = attach(1);
    f.reply          = true;
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);
    twfRequire(f.delivered == 3 && ! f.reply, "synchronous peer DATA did not reach the application");
    advanceClock(2);
    expectFrame(1, kMuxFlagRelease, 3);
    // A hold cleared before a wire decision must not manufacture a frame pair.
    wloopEnterOperation();
    tunnelHoldPressure(f.owner, f.app[1], false);
    tunnelReleaseInput(f.owner, f.app[1], false);
    wloopLeaveOperation(f.env.loop);
    expectQuiet();
    f.pause_in_sink = true;
    receiveFrame(1, kMuxFlagData, 5);
    expectFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagData, 42);
    advanceClock(2);
    twfRequire(f.delivered == 8 && bufferqueueGetLength(&app->queue) == 42,
               "paused sink lost or received retained input");
    expectQuiet();
    tunnelHoldPressure(f.carrier, f.parent, true);
    tunnelReleaseInput(f.owner, f.app[1], false);
    advanceClock(2);
    expectQuiet();
    twfRequire(f.delivered == 50, "blocked reverse traffic stopped local delivery");
    tunnelReleaseInput(f.carrier, f.parent, true);
    muxCreditPump(f.credit);
    const mux_frame_t next = capturedHeader();
    if (next.flags == kMuxFlagFlowResume)
        expectFrame(1, kMuxFlagFlowResume, 0);
    expectFrame(1, kMuxFlagRelease, 50);
    if (next.flags != kMuxFlagFlowResume)
        expectFrame(1, kMuxFlagFlowResume, 0);
    localFinish(1);
    completeClose(1);
    teardown();
}

static void testBlockedChildHandoff(void)
{
    setup();
    negotiate(2);
    app_state_t *slow = attach(1);
    attach(2);
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);

    wloopEnterOperation();
    receiveFrame(1, kMuxFlagData, 3);
    twfParkPayload(&f.gate, f.owner, f.app[1], false);
    wloopLeaveOperation(f.env.loop);
    expectFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagData, 5);
    advanceClock(5);
    twfRequire(! f.delivered && bufferqueueGetLength(&slow->queue) == 5 && tunnelPayloadPending(f.app[1], false) &&
                   ! tunnelDispatchHasRunnableEntries(f.app[1]),
               "parked handoff bypassed packed storage or reached the receiver");
    /* A blocked destination alone cannot hold up the opposite stream,
     * a sibling or a control frame. No Release has been earned. */
    produce(1, 2);
    expectFrame(1, kMuxFlagData, 2);
    produce(2, 1);
    expectFrame(2, kMuxFlagOpen, 0);
    expectFrame(2, kMuxFlagData, 1);
    expectQuiet();

    // Pressure and delivery can become ready on the same child turn.
    // Send one Resume and release exactly the delivered prefix and suffix.
    twfReleasePayload(&f.gate);
    expectFrame(1, kMuxFlagFlowResume, 0);
    advanceClock(5);
    twfRequire(f.delivered == 8 && ! bufferqueueGetCharge(&slow->queue), "child unblock stranded an earlier suffix");
    expectFrame(1, kMuxFlagRelease, 8);

    wloopEnterOperation();
    receiveFrame(1, kMuxFlagData, 2);
    twfParkPayload(&f.gate, f.owner, f.app[1], false);
    wloopLeaveOperation(f.env.loop);
    expectFrame(1, kMuxFlagFlowPause, 0);
    localFinish(1);
    expectFrame(1, kMuxFlagClose, 0);
    expectFrame(1, kMuxFlagRelease, 10);
    receiveFrame(1, kMuxFlagClose, 0);
    expectFrame(1, kMuxFlagDone, 0);
    receiveFrame(1, kMuxFlagDone, 0);
    twfRequire(f.delivered == 8, "detachment entered a retired sink");
    localFinish(2);
    completeClose(2);
    teardown();
}

static void pauseAfterSubmission(tunnel_t *owner, line_t *child)
{
    twfRequire(owner == f.owner && child == f.app[1], "the carrier handoff needs a child turn");
    produce(1, 2 * kWindow);
    twfParkPayload(&f.gate, f.carrier, f.parent, true);
}

static void testBlockedCarrierHandoff(void)
{
    setup();
    negotiateWindow(1, 4 * kWindow);
    app_state_t *app = attach(1);
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);
    f.owner->fnEstD = pauseAfterSubmission;
    tunnelDownstreamEst(f.owner, f.app[1]);
    advanceClock(5);
    twfRequire(tunnelPayloadPending(f.parent, true) && ! tunnelDispatchHasRunnableEntries(f.parent) &&
                   tunnelConsumerPaused(f.owner, f.app[app->cid], true),
               "blocked carrier lost a framed write or released the producer");
    expectQuiet();
    receiveFrame(1, kMuxFlagData, 3);
    advanceClock(5);
    twfRequire(f.delivered == 3, "blocked carrier output stopped decoding the other direction");
    expectQuiet();
    twfReleasePayload(&f.gate);
    advanceClock(5);
    expectFrame(1, kMuxFlagData, kWindow);
    expectFrame(1, kMuxFlagRelease, 3);
    expectFrame(1, kMuxFlagData, kWindow);
    twfRequire(! tunnelConsumerPaused(f.owner, f.app[app->cid], true), "carrier unblocked without resuming the writer");
    localFinish(1);
    completeClose(1);
    teardown();
}

static void testFinalWriteBeforeWake(void)
{
    setup();
    negotiate(1);
    attach(1);
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);
    localFinish(1);
    expectFrame(1, kMuxFlagClose, 0);
    tunnelHoldPressure(f.carrier, f.parent, true);
    receiveFrame(1, kMuxFlagClose, 0);
    expectQuiet();
    twfRequire(muxParentOutputBusy(&f.output) && ! f.idle_calls, "last DONE had no writer");

    // The peer's DONE runs the pump before the released writer's turn.
    // The carrier holds again while accepting our last frame.
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(f.carrier, f.parent);
    f.hold_after_write = true;
    receiveFrame(1, kMuxFlagDone, 0);
    wloopLeaveOperation(f.env.loop);
    expectFrame(1, kMuxFlagDone, 0);
    twfRequire(! muxCreditCount(f.credit) && tunnelConsumerPaused(f.mux, f.parent, true),
               "the final write did not remove the last session and rehold the carrier");
    twfRequire(f.idle_calls == 1 && ! muxParentOutputBusy(&f.output),
               "a superseded writer kept the empty carrier busy");
    teardown();
}

static void testDeferredInputBudget(void)
{
    // A direct carrier write keeps the pump busy. The incoming buffer fits
    // the stream alone, but retaining it alongside the paused CID would not.
    mux_memory_budget_t budget;
    const uint32_t      receive = 8U * kWindow;
    muxMemoryBudgetInit(&budget, receive + kMuxDefaultParentWriteLimit, receive, kMuxDefaultParentWriteLimit);
    twfRequire(muxMemoryReserveParent(&budget, NULL), "failed to reserve the credit parent");
    setupEngine(false, &budget);
    negotiate(1);
    attach(1);
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);
    tunnelHoldPressure(f.owner, f.app[1], false);
    expectFrame(1, kMuxFlagFlowPause, 0);
    receiveFrame(1, kMuxFlagData, kWindow);
    sbuf_t *buf = sbufCreateWithPadding(receive - kWindow, kPadding);
    sbufSetLength(buf, kMuxFrameLength);
    mux_wire_header_t header;
    muxSetMuxFrameHeader(&header, 1, 1, kMuxFlagData);
    sbufWrite(buf, &header, kMuxFrameLength);
    twfRequire(sbufGetQueueCharge(buf) < receive && bufferbudgetGetUsage(&f.inbound).charge >= kWindow,
               "deferred input did not exercise the combined limit");
    f.output.pumping = true;
    tunnelPrevDownstreamPayload(f.carrier, f.parent, buf);
    twfRequire(tunnelInputBytes(f.mux, f.parent, false) == kMuxFrameLength &&
                   muxCreditAssemblyCharge(f.credit) + bufferbudgetGetUsage(&f.inbound).charge < receive &&
                   tunnelInputHeld(f.mux, f.parent, false),
               "busy pump did not compact the oversized input within shared capacity");
    twfRequire(tunnelWakePending(&f.output.turn), "busy output did not defer the credit pump");
    f.output.pumping = false;
    advanceClock(1);
    twfRequire(! tunnelInputBytes(f.mux, f.parent, false) && ! tunnelInputHeld(f.mux, f.parent, false),
               "credit pump left a consumed header blocking its own body");
    sbuf_t *last = makeBuffer(1);
    sbufWriteUI8(last, 0x7b);
    tunnelPrevDownstreamPayload(f.carrier, f.parent, last);
    localFinish(1);
    expectFrame(1, kMuxFlagClose, 0);
    expectFrame(1, kMuxFlagRelease, kWindow + 1U);
    f.expect_loss = true;
    receiveFrame(1, kMuxFlagRelease, 2);
    twfRequire(! f.credit && atomicLoadU64Relaxed(&budget.used) == receive, "deferred loss retained staging");
    teardown();
    muxMemoryRelease(&budget, receive);
    muxMemoryCheckEmpty(&budget);
}

// One full turn of controls, followed by the beginning of another frame.
static void receiveAfterTurn(const uint8_t *tail, unsigned length)
{
    const unsigned    kTurn = 256 * kMuxFrameLength;
    sbuf_t           *batch = makeBuffer(kTurn + length);
    mux_wire_header_t header;
    muxSetMuxFrameHeader(&header, 0, 0, kMuxFlagPong);
    for (size_t j = 0; j < kTurn; j += kMuxFrameLength)
        memoryCopy(sbufGetMutablePtr(batch) + j, &header, kMuxFrameLength);
    memoryCopy(sbufGetMutablePtr(batch) + kTurn, tail, length);
    tunnelPrevDownstreamPayload(f.carrier, f.parent, batch);
}

static void testInputAtPumpLimit(void)
{
    enum
    {
        kTail = kMuxFrameLength + kMuxReleaseLength
    };
    for (unsigned split = kMuxFrameLength - 1; split <= kTail; ++split)
    {
        setup();
        negotiate(1);
        attach(1);
        produce(1, kWindow);
        expectFrame(1, kMuxFlagOpen, 0);
        expectFrame(1, kMuxFlagData, kWindow);

        // Only a complete Release can make progress without another read.
        mux_wire_header_t header;
        uint8_t           tail[kTail];
        muxSetMuxFrameHeader(&header, kMuxReleaseLength, 1, kMuxFlagRelease);
        memoryCopy(tail, &header, kMuxFrameLength);
        muxEncodeRelease(tail + kMuxFrameLength, kWindow);
        receiveAfterTurn(tail, split);
        twfRequire(tunnelInputBytes(f.mux, f.parent, false) == split && muxCreditAssemblyCharge(f.credit) &&
                       tunnelInputHeld(f.mux, f.parent, false) == (split == kTail) &&
                       tunnelConsumerPaused(f.owner, f.app[1], true),
                   "spent pump failed to distinguish a partial Release from a runnable one");
        if (split < kTail)
        {
            sbuf_t *rest = makeBuffer(kTail - split);
            sbufWrite(rest, tail + split, kTail - split);
            tunnelPrevDownstreamPayload(f.carrier, f.parent, rest);
        }
        advanceClock(0);
        twfRequire(! tunnelInputHeld(f.mux, f.parent, false) && ! muxCreditAssemblyCharge(f.credit) &&
                       ! tunnelConsumerPaused(f.owner, f.app[1], true),
                   "the completed Release failed to restore credit and retire its storage");

        // A nonempty DATA header commits its length once, with or without
        // a byte ready for the next turn. No body can bypass the quantum.
        const bool with_body = split % 2;
        muxSetMuxFrameHeader(&header, 1, 1, kMuxFlagData);
        memoryCopy(tail, &header, kMuxFrameLength);
        tail[kMuxFrameLength] = 0x7b;
        receiveAfterTurn(tail, kMuxFrameLength + with_body);
        twfRequire(! f.delivered && muxCreditHasIncompleteData(f.credit, 1) &&
                       tunnelInputHeld(f.mux, f.parent, false) == with_body,
                   "spent pump failed to distinguish a missing DATA body from a runnable one");
        if (! with_body)
        {
            sbuf_t *body = makeBuffer(1);
            sbufWriteUI8(body, 0x7b);
            tunnelPrevDownstreamPayload(f.carrier, f.parent, body);
        }
        advanceClock(0);
        twfRequire(f.delivered == 1 && ! muxCreditHasIncompleteData(f.credit, 1) &&
                       ! muxCreditAssemblyCharge(f.credit) && ! tunnelInputHeld(f.mux, f.parent, false),
                   "credit pump lost the pending DATA or retained its storage");
        advanceClock(5);
        expectFrame(1, kMuxFlagRelease, 1);
        localFinish(1);
        completeClose(1);
        teardown();
    }
}

static void testHandshakeExpiry(void)
{
    setup();
    advanceClock(9999);
    f.expect_loss = true;
    advanceClock(1);
    twfRequire(! f.credit && ! f.parent, "silent peer retained a parent indefinitely");
    teardown();
}

static void testStagingRefusal(void)
{
    setup();
    negotiate(2);
    attach(1);
    attach(2);
    produce(1, 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, 1);
    receiveFrame(1, kMuxFlagFlowPause, 0);
    line_t *child = f.app[1];
    lineRef(child);
    // Neither the peer hold nor a full staging queue may block a RESET.
    produce(1, 9 * kWindow);
    twfRequire(! lineIsAlive(child), "staging overflow left the producer alive");
    twfRequireOwnedLineReclaimed(child, "staging overflow");
    expectFrame(1, kMuxFlagReset, 0);
    produce(2, 3);
    expectFrame(2, kMuxFlagOpen, 0);
    expectFrame(2, kMuxFlagData, 3);
    receiveFrame(1, kMuxFlagClose, 0);
    expectFrame(1, kMuxFlagDone, 0);
    receiveFrame(1, kMuxFlagDone, 0);
    localFinish(2);
    completeClose(2);
    teardown();
}

static void testPeerCloseCancelsStaging(void)
{
    setup();
    negotiate(1);
    attach(1);
    produce(1, kWindow + 17);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, kWindow);
    line_t *child = f.app[1];
    lineRef(child);
    receiveFrame(1, kMuxFlagClose, 0);
    twfRequire(! lineIsAlive(child), "peer Close waited for credit for canceled reverse bytes");
    twfRequireOwnedLineReclaimed(child, "peer Close");
    expectFrame(1, kMuxFlagClose, 0);
    expectFrame(1, kMuxFlagDone, 0);
    // Both terminal markers have crossed. A final in-order RELEASE can
    // still arrive before peer DONE but must never revive the canceled work.
    receiveFrame(1, kMuxFlagRelease, kWindow);
    receiveFrame(1, kMuxFlagDone, 0);
    teardown();
}

static void testTerminalExpiry(void)
{
    setup();
    negotiate(1);
    attach(1);
    produce(1, kWindow + 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, kWindow);
    localFinish(1);
    expectQuiet();
    // No new credit. A drain timeout may cancel staging but cannot
    // refund outstanding bytes or make another opening selectable.
    advanceClock(29999);
    expectQuiet();
    advanceClock(1);
    expectFrame(1, kMuxFlagReset, 0);
    twfRequire(muxCreditCount(f.credit) == 1 && ! muxCreditCanAttach(f.credit),
               "deadline prematurely refunded a pending session");
    advanceClock(9999);
    f.expect_loss = true;
    advanceClock(1);
    twfRequire(! f.credit && ! f.parent, "peer silence outlived the terminal grace period");
    teardown();
}

static void testConfirmationDuringGrace(void)
{
    setup();
    negotiate(2);
    attach(1);
    attach(2);
    produce(1, kWindow + 1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagData, kWindow);
    localFinish(1);
    produce(2, 1);
    expectFrame(2, kMuxFlagOpen, 0);
    expectFrame(2, kMuxFlagData, 1);

    advanceClock(30000);
    expectFrame(1, kMuxFlagReset, 0);
    advanceClock(9999);
    receiveFrame(1, kMuxFlagClose, 0);
    expectFrame(1, kMuxFlagDone, 0);
    receiveFrame(1, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(f.credit) == 1, "late confirmation retired a healthy sibling");

    // Cross the original grace deadline. The surviving stream can borrow
    // all returned credit and complete without replacing its carrier.
    advanceClock(2);
    produce(2, kWindow - 1);
    expectFrame(2, kMuxFlagData, kWindow - 1);
    localFinish(2);
    completeClose(2);
    teardown();
}

static void testUnpublishedProgress(void)
{
    setup();
    negotiate(1);
    attach(1);
    localFinish(1);
    expectFrame(1, kMuxFlagOpen, 0);
    expectFrame(1, kMuxFlagClose, 0);
    // Crossed DATA is deliberately discarded after local Finish. The
    // carrier blocks every RELEASE, so the sender still owes all of it.
    tunnelHoldPressure(f.carrier, f.parent, true);
    for (uint32_t remaining = f.local.child; remaining != 0;)
    {
        const uint32_t chunk = min(remaining, (uint32_t) kMuxMaxDataFrameLength);
        receiveFrame(1, kMuxFlagData, chunk);
        remaining -= chunk;
    }
    expectQuiet();
    mux_wire_header_t header;
    muxSetMuxFrameHeader(&header, 1, 1, kMuxFlagData);
    sbuf_t *declaration = makeBuffer(kMuxFrameLength);
    sbufWrite(declaration, &header, kMuxFrameLength);
    f.expect_loss = true;
    tunnelPrevDownstreamPayload(f.carrier, f.parent, declaration);
    twfRequire(! f.credit && ! f.parent, "over-credit declaration waited for its body or used unpublished progress");
    teardown();
}

static void testInvalidProgress(void)
{
    for (unsigned decreasing = 0; decreasing < 2; ++decreasing)
    {
        setup();
        negotiate(1);
        attach(1);
        produce(1, 3);
        expectFrame(1, kMuxFlagOpen, 0);
        expectFrame(1, kMuxFlagData, 3);
        localFinish(1);
        expectFrame(1, kMuxFlagClose, 0);
        receiveFrame(1, kMuxFlagRelease, 2);
        f.expect_loss = true;
        receiveFrame(1, kMuxFlagRelease, decreasing ? 1 : 4);
        twfRequire(! f.credit && ! f.parent, "invalid progress accepted while closing");
        teardown();
    }
}

int main(void)
{
    TEST_RUN_CASE(testProtectedOpenings);
    TEST_RUN_CASE(testIndependentFinish);
    TEST_RUN_CASE(testSharedWakeWithoutSuffix);
    TEST_RUN_CASE(testFixedWindow);
    TEST_RUN_CASE(testAdaptiveWindow);
    TEST_RUN_CASE(testAdaptiveLatePayload);
    TEST_RUN_CASE(testAdaptivePauseAndResume);
    TEST_RUN_CASE(testAdaptiveIdleRestart);
    TEST_RUN_CASE(testAdaptiveSharedWake);
    TEST_RUN_CASE(testBothWritersPausedAtFinish);
#if WW_HAVE_SPLICE
    TEST_RUN_CASE(testSplitSplice);
#endif
    TEST_RUN_CASE(testReentrantProgress);
    TEST_RUN_CASE(testBlockedChildHandoff);
    TEST_RUN_CASE(testBlockedCarrierHandoff);
    TEST_RUN_CASE(testFinalWriteBeforeWake);
    TEST_RUN_CASE(testDeferredInputBudget);
    TEST_RUN_CASE(testInputAtPumpLimit);
    TEST_RUN_CASE(testStagingRefusal);
    TEST_RUN_CASE(testPeerCloseCancelsStaging);
    TEST_RUN_CASE(testHandshakeExpiry);
    TEST_RUN_CASE(testTerminalExpiry);
    TEST_RUN_CASE(testConfirmationDuringGrace);
    TEST_RUN_CASE(testUnpublishedProgress);
    TEST_RUN_CASE(testInvalidProgress);
    puts("muxcommon_credit_parent_test: all cases passed");
    return 0;
}
