/*
 * Covers: mux parent output cases; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 * Organization: The node-specific seam, reentrant observers and parser/queue ownership oracle are shared
 * across these cases. Existing client/server translation units and conditional scenario headers preserve
 * structure-header and macro isolation.
 */
/* Shared behavioral cases, included by the two existing Mux framing fixtures. */
#include "fixtures/payload_gate.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"

#ifdef MUX_OUTPUT_CLIENT
#define pq_fixture_t         muxclient_fixture_t
#define pq_state_t           muxclient_lstate_t
#define pq_tstate_t          muxclient_tstate_t
#define pqSend               tunnelUpstreamPayload
#define pqReceive            tunnelDownstreamPayload
#define pqChildDeliveries(f) ((f)->trace.prev_payload)
#define pqFinish(t, line)    closeFrameEndpoint((t)->prev, line)
#define pqCreate             muxclientTunnelCreate
#define pqDestroy            muxclientTunnelDestroy
#define pqSibling            createClientSibling
#define pqDestroySibling     destroySurvivingClientChild
#define pqParentSink(f)      ((f)->next)
#define pqSource(f)          ((f)->prev)
#define pqPayloadSlot        fnPayloadU
#define pqCapture            twfNextPayload
#define pqRecord             twfRecordNextPayload
#else
#define pq_fixture_t         muxserver_fixture_t
#define pq_state_t           muxserver_lstate_t
#define pq_tstate_t          muxserver_tstate_t
#define pqSend               tunnelDownstreamPayload
#define pqReceive            tunnelUpstreamPayload
#define pqChildDeliveries(f) ((f)->trace.next_payload)
#define pqFinish(t, line)    closeFrameEndpoint((t)->next, line)
#define pqCreate             muxserverTunnelCreate
#define pqDestroy            muxserverTunnelDestroy
#define pqSibling            createServerSibling
#define pqDestroySibling     destroyServerSibling
#define pqParentSink(f)      ((f)->prev)
#define pqSource(f)          ((f)->next)
#define pqPayloadSlot        fnPayloadD
#define pqCapture            twfPrevPayload
#define pqRecord             twfRecordPrevPayload
#endif

/* sbufConcat may grow its first buffer. Its internal destruction is in the
 * same translation unit as sbufDestroy, so --wrap=sbufDestroy cannot observe
 * that call. Track the replacement at the public concat boundary instead. */
sbuf_t *__real_sbufConcat(sbuf_t *root, const sbuf_t *buf);
sbuf_t *__wrap_sbufConcat(sbuf_t *root, const sbuf_t *buf);

sbuf_t *__wrap_sbufConcat(sbuf_t *root, const sbuf_t *buf)
{
    sbuf_t *result = __real_sbufConcat(root, buf);
    if (result != root)
    {
        twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, root);
        twfLedgerForget(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, root);
        if (! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, result))
            twfTrackAcquired(result);
    }
    return result;
}

#include "mux_splice_retention_probe.h"

static bool     pqObserveSnapshot;
static size_t   pqLargestAllocation;
void           *__real_memoryAllocate(size_t size);
void           *__wrap_memoryAllocate(size_t size);
void           *__wrap_memoryAllocate(size_t size)
{
    if (pqObserveSnapshot && size > pqLargestAllocation)
        pqLargestAllocation = size;
    return __real_memoryAllocate(size);
}

static pq_fixture_t *pqFixture;
static unsigned      pqRetries, pqDeliveries;
static unsigned      pqPauseAt, pqNestedAt, pqToggleAt, pqKeepaliveAt, pqLossAt;

/* Each synthetic endpoint owns its own hold. Keep this advisory so a
 * consumer gate can be tested independently of the carrier's state. */
static bool pqHeld(line_t *line)
{
    return tunnelConsumerPaused(pqSource(pqFixture), line, ! kReceiveUp);
}

static bool pqWriterWaiting(pq_fixture_t *f, line_t *line)
{
    return tunnelInputAwaitingResume(f->mux, line, ! kReceiveUp) && tunnelInputHasItem(f->mux, line, ! kReceiveUp);
}

static void pqWaitForProduction(line_t *line, TunnelProgressFn job)
{
    tunnel_t *source = pqSource(pqFixture);
    if (kReceiveUp)
        source->onRetryDownstream = job;
    else
        source->onRetryUpstream = job;
    twfRequire(pqHeld(line) && tunnelProduce(source, line, ! kReceiveUp) == kTunnelFlowWaiting,
               "a held source did not park its next operation");
}

static void pqReady(tunnel_t *source, line_t *line)
{
    twfRequire(source == pqSource(pqFixture) && tunnelProduce(source, line, ! kReceiveUp) == kTunnelFlowProceed,
               "source retry ran without permission");
    ++pqRetries;
}

/* Route the fault through the endpoint's own callback. Cross-line
 * requests wait for normal dispatch, including behind earlier work. */
static void pqRequestParentLoss(pq_fixture_t *f)
{
    pqParentSink(f)->fnEstD = closeFrameEndpoint;
    tunnelDownstreamEst(pqParentSink(f), f->parent_l);
}

static void pqRequestChildClose(pq_fixture_t *f)
{
    pqSource(f)->fnEstD = closeFrameEndpoint;
    tunnelDownstreamEst(pqSource(f), f->child_l);
}

static void pqParentPause(pq_fixture_t *f)
{
    tunnelHoldPressure(pqParentSink(f), f->parent_l, ! kReceiveUp);
}

static void pqParentResume(pq_fixture_t *f)
{
    tunnelReleaseInput(pqParentSink(f), f->parent_l, ! kReceiveUp);
}

/* Only fixture roots run the owner loop. A release in a callback
 * leaves that work to the outermost turn. */
static void pqReleaseParent(pq_fixture_t *f)
{
    pqParentResume(f);
    muxTestSettle();
}

/* Inject a control at the carrier handoff. Probe tokens belong to the
 * carrier, while FlowPause and FlowResume update a particular child. */
static bool pqControl(pq_fixture_t *f, line_t *child, mux_cid_t cid, uint8_t flag)
{
    sbuf_t *buf = muxControlFrame(f->mux, f->parent_l, cid, flag, false);
    return muxSendParentOutput(f->mux, f->parent_l, buf, child ? lineGetState(child, f->mux) : NULL, flag);
}

static void pqObserveCarrier(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    // A parked handoff replays before the carrier releases its producer.
    twfRequire(! tunnelConsumerPaused(pqFixture->mux, l, ! kReceiveUp) || tunnelInputReleasing(t, l, ! kReceiveUp),
               "strict parent received fresh output while paused");
    ++pqDeliveries;
    pqRecord(t, l, buf);
    if (pqDeliveries == pqLossAt)
    {
        closeFrameEndpoint(t, l);
        return;
    }
    if (pqDeliveries == pqNestedAt)
        pqSend(pqFixture->mux, pqFixture->child_l, makePatternPayload(pqFixture, 4));
    if (pqDeliveries == pqPauseAt)
        pqParentPause(pqFixture);
    if (pqDeliveries == pqKeepaliveAt)
    {
        discard pqControl(pqFixture, NULL, 91, kMuxFlagPong);
        discard pqControl(pqFixture, NULL, 92, kMuxFlagPong);
    }
    if (pqDeliveries == pqToggleAt)
    {
        pqParentPause(pqFixture);
        pqParentResume(pqFixture);
    }
}

static input_result_t pqSink(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(tunnelStreamBufferFits(buf), "Mux handed oversized output to the carrier");
    pqObserveCarrier(t, line, buf);
    return kInputReady;
}

static void pqInstallHooks(pq_fixture_t *f)
{
    pqFixture = f;
    pqRetries = pqDeliveries = 0;
    pqPauseAt = pqNestedAt = pqToggleAt = pqKeepaliveAt = pqLossAt = 0;
    pqParentSink(f)->pqPayloadSlot                                 = pqSink;
}

static void pqSetup(pq_fixture_t *f)
{
    fixtureSetup(f, 4096);
    pqInstallHooks(f);
}

/* A protocol relay still needs input while the service is held. This
 * exercises Mux's byte thresholds independently of downstream pressure. */
static void pqSetupThreshold(pq_fixture_t *f)
{
    frameSerialPath = true;
    pqSetup(f);
    frameSerialPath = false;
    tunnelRequireControlInput(f->hops[0], f->child_l, kReceiveUp, true);
}

static void pqDispatchDeferredWork(pq_fixture_t *f)
{
    // An event-loop wait can return early on an unrelated wake.
    discard wloopProcessEvents(f->env.loop, 20);
    discard wloopProcessEvents(f->env.loop, 20);
}

/* Enter the server's ordinary streaming phase through its real receive path before
 * installing callbacks that exercise partial-frame delivery. Client input is unchanged. */
static void pqStartStreamingChild(pq_fixture_t *f)
{
#ifdef MUX_OUTPUT_CLIENT
    discard f;
#else
    const twf_trace_t trace = f->trace;
    sbuf_t           *input = bufferpoolGetSmallBuffer(f->env.pool);
    sbufSetLength(input, kMuxFrameLength + 1);
    writeFrameHeader(sbufGetMutablePtr(input), 1, kMuxFlagData, kTestChildCid);
    sbufGetMutablePtr(input)[kMuxFrameLength] = 0xa5;
    pqReceive(f->mux, f->parent_l, input);
    twfRequire(f->trace.next_payload == trace.next_payload + 1 && f->trace.capture_len == trace.capture_len + 1 &&
                   f->capture[trace.capture_len] == 0xa5,
               "complete first DATA frame did not establish child streaming");
    f->trace = trace;
#endif
}

static mux_parent_output_t *pqOutput(pq_fixture_t *f)
{
    pq_state_t *parent = lineGetState(f->parent_l, f->mux);
    return &parent->parent_state->output;
}

/* Express thresholds in pooled allocations, including empty DATA. */
static void pqWatermarks(pq_fixture_t *f, uint32_t high, uint32_t low)
{
    pq_tstate_t   *ts                        = tunnelGetState(f->mux);
    const uint32_t cost = (uint32_t) (pooledBufferCharge(f->env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = high * cost;
    ts->limits.parent_write_resume_threshold = low * cost;
}

static line_t *pqJoinThrottled(pq_fixture_t *f, pq_state_t *parent, mux_cid_t cid)
{
    line_t *line = pqSibling(f, parent, cid);
    twfRequire(tunnelInputHeld(f->mux, line, ! kReceiveUp), "new child missed the shared gate at startup");
    twfRequire(pqHeld(line), "the joining producer missed inherited pressure");
    return line;
}

static void caseKeepaliveParentPause(void)
{
    twfSetCase("keepalive controls obey carrier pressure and share ordinary FIFO order and charge");
    pq_fixture_t f;
    pqSetup(&f);
    pqPauseAt = pqKeepaliveAt = 1;
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    twfRequire(tunnelConsumerPaused(f.mux, f.parent_l, ! kReceiveUp) && pqDeliveries == 1 &&
                   muxOutputCharge(pqOutput(&f)) != 0,
               "reentrant Pong replies escaped the carrier hold or lost their charge");
    pq_state_t *parent  = lineGetState(f.parent_l, f.mux);
    line_t     *sibling = pqSibling(&f, parent, 100);
    pqSend(f.mux, sibling, makePatternPayload(&f, 2));
    const size_t charge = muxOutputCharge(pqOutput(&f));
    twfRequire(charge != 0 && pqDeliveries == 1, "ordinary output escaped Pause");
    discard pqControl(&f, NULL, 93, kMuxFlagPing);
    twfRequire(pqDeliveries == 1 && muxOutputCharge(pqOutput(&f)) > charge,
               "paused Ping escaped its FIFO or lost its charge");
    pqReleaseParent(&f);
    frame_view_t   frames[16];
    const uint32_t count = parseFrames(f.capture, f.trace.capture_len, frames, 16);
    twfRequire(pqDeliveries == 5 && muxOutputCharge(pqOutput(&f)) == 0 && count >= 5 &&
                   frames[count - 4].flags == kMuxFlagPong && frames[count - 4].cid == 91 &&
                   frames[count - 3].flags == kMuxFlagPong && frames[count - 3].cid == 92 &&
                   frames[count - 2].flags == kMuxFlagData && frames[count - 1].flags == kMuxFlagPing &&
                   frames[count - 1].cid == 93,
               "Resume lost or reordered control/application frames or failed to settle charge");
    fixtureTeardown(&f);
}

static void caseKeepaliveParentLoss(void)
{
    twfSetCase("terminal keepalive callback settles queued controls and paused application output");
    pq_fixture_t f;
    pqSetup(&f);
    pqPauseAt = pqNestedAt = pqKeepaliveAt = 1;
    pqLossAt                               = 3;
    lineRef(f.parent_l);
    lineRef(f.child_l);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    twfRequire(pqDeliveries == 1, "terminal fixture emitted queued output through Pause");
    pqReleaseParent(&f);
    twfRequire(pqDeliveries == 3, "terminal Pong delivered later control or application frames");
    twfRequireLineStateZeroed(f.parent_l, f.mux, "terminal Pong retained parent queues");
    twfRequireLineStateZeroed(f.child_l, f.mux, "terminal Pong retained child state");
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(! lineIsAlive(f.parent_l), "terminal Pong left owned parent alive");
    lineUnref(f.parent_l);
    f.parent_l = NULL;
    lineUnref(f.child_l);
#else
    twfRequire(! lineIsAlive(f.child_l), "terminal Pong left owned child alive");
    lineUnref(f.child_l);
    f.child_l = NULL;
    lineUnref(f.parent_l);
#endif
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&f);
}

static void caseParentPumpReentrancy(void)
{
    twfSetCase("parent FIFO handles repeated holds, nested output and a transient release cycle");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 5, 1);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    line_t     *second = pqSibling(&f, parent, 100);
    line_t     *third  = pqSibling(&f, parent, 101);
    pqPauseAt = 1;
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqSend(f.mux, second, makePatternPayload(&f, 2));
    pqSend(f.mux, third, makePatternPayload(&f, 3));
    twfRequire(pqControl(&f, f.child_l, kTestChildCid, kMuxFlagFlowPause), "queued FlowPause failed");
    twfRequire(pqControl(&f, f.child_l, kTestChildCid, kMuxFlagFlowResume), "queued FlowResume failed");
    pqParentPause(&f);
    twfRequire(! pqHeld(f.child_l) && ! pqHeld(second) && ! pqHeld(third) && pqDeliveries == 1,
               "carrier Pause escaped below high water");
    const size_t charge = muxOutputCharge(pqOutput(&f));
    pqPauseAt           = 2;
    pqReleaseParent(&f);
    twfRequire(pqDeliveries == 2 && muxOutputCharge(pqOutput(&f)) < charge && muxOutputCharge(pqOutput(&f)) > 0,
               "Pause during drain lost residual accounting");
    pqNestedAt = 3;
    pqToggleAt = 3;
    pqReleaseParent(&f);
    pqReleaseParent(&f);
    twfRequire(pqDeliveries == 6 && muxOutputCharge(pqOutput(&f)) == 0 && ! pqHeld(f.child_l) && ! pqHeld(second) &&
                   ! pqHeld(third),
               "nested output was stranded, duplicated, or caused source pressure");
    frame_view_t frames[8];
    unsigned     n = parseFrames(f.capture, f.trace.capture_len, frames, 8);
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(frames[0].flags == kMuxFlagOpen, "first Data lost Open");
    unsigned start = 1;
#else
    unsigned start = 0;
#endif
    twfRequire(n == start + 6 && frames[start].length == 1 && frames[start + 1].length == 2 &&
                   frames[start + 2].length == 3 && frames[start + 3].flags == kMuxFlagFlowPause &&
                   frames[start + 4].flags == kMuxFlagFlowResume && frames[start + 5].length == 4,
               "nested Data overtook previously submitted output");
    fixtureTeardown(&f);
}

static void pqEarlyRetry(tunnel_t *t, line_t *l)
{
    twfRequire(muxOutputCharge(pqOutput(pqFixture)) > 0, "producer release waited for an empty FIFO");
    pqReady(t, l);
}

static void caseBlockedWriterBelowHighWater(void)
{
    twfSetCase("a paused carrier keeps accepting DATA below high water without source pressure");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 3, 1);
    pq_state_t *parent  = lineGetState(f.parent_l, f.mux);
    line_t     *sibling = pqSibling(&f, parent, 101);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pq_state_t *writer = lineGetState(f.child_l, f.mux);
    pq_state_t *idle   = lineGetState(sibling, f.mux);
    twfRequire(! pqHeld(f.child_l) && ! pqHeld(sibling) && ! writer->child_flow.parent_write_paused &&
                   ! idle->child_flow.parent_write_paused && ! pqOutput(&f)->sources_throttled && pqDeliveries == 0,
               "transport Pause propagated to a source below high water");
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 0));
    twfRequire(! pqHeld(f.child_l) && muxOutputCount(pqOutput(&f)) == 2, "a subsequent write stalled below high water");
    pqReleaseParent(&f);
    twfRequire(! pqHeld(f.child_l) && ! pqHeld(sibling) && pqDeliveries == 2 && muxOutputCharge(pqOutput(&f)) == 0,
               "carrier recovery lost DATA or signaled an unpaused source");
    fixtureTeardown(&f);
}

static void caseParentEarlyRelease(void)
{
    twfSetCase("writable parent releases producers with retained output");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                   = tunnelGetState(f.mux);
    const size_t charge                      = (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = (uint32_t) (2 * charge);
    ts->limits.parent_write_resume_threshold = (uint32_t) charge;
    ts->limits.parent_write_limit            = (uint32_t) (4 * charge);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 2));
    pqWaitForProduction(f.child_l, pqEarlyRetry);
    pqReleaseParent(&f);
    twfRequire(pqRetries == 1 && muxOutputCharge(pqOutput(&f)) == 0, "early release failed to drain");
    fixtureTeardown(&f);
}

static void caseParentResumeBoundary(unsigned mode)
{
    twfSetCase("resume boundary uses post-delivery transport state and preserves hysteresis");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t   *ts                 = tunnelGetState(f.mux);
    const uint32_t cost               = (uint32_t) (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = 3 * cost;
    ts->limits.parent_write_resume_threshold = cost + (mode == 2 ? 1 : 0);
    ts->limits.parent_write_limit            = 6 * cost;
    pqParentPause(&f);
    for (unsigned i = 0; i < 3; ++i)
        pqSend(f.mux, f.child_l, makePatternPayload(&f, i + 1));
    pqPauseAt = 1;
    pqReleaseParent(&f);
    twfRequire(muxOutputCharge(pqOutput(&f)) == 2 * cost && pqHeld(f.child_l), "released above resume threshold");
    pqPauseAt = 2;
    pqReleaseParent(&f);
    twfRequire(muxOutputCharge(pqOutput(&f)) == cost && pqHeld(f.child_l), "released before observing transport Pause");
    pqWaitForProduction(f.child_l, pqEarlyRetry);
    pqPauseAt                  = 3;
    pqReleaseParent(&f);
    twfRequire(pqRetries == 1 && ! pqOutput(&f)->sources_throttled, "writable low queue did not release");
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 4));
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 5));
    twfRequire(! pqHeld(f.child_l) && ! pqOutput(&f)->sources_throttled && muxOutputCharge(pqOutput(&f)) == 2 * cost,
               "carrier Pause reapplied pressure before the next high-water crossing");
    pqPauseAt = 0;
    pqReleaseParent(&f);
    fixtureTeardown(&f);
}

static void pqFifoRetry(tunnel_t *t, line_t *l)
{
    if (l == pqFixture->child_l && ! pqRetries)
    {
        pqEarlyRetry(t, l);
        pqSend(pqFixture->mux, l, makePatternPayload(pqFixture, 4));
    }
    else
        pqReady(t, l);
}

static void caseParentResumeFIFO(void)
{
    twfSetCase("synchronous resumed payload follows retained Data and controls");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t   *ts                 = tunnelGetState(f.mux);
    const uint32_t cost               = (uint32_t) (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = 2 * cost;
    ts->limits.parent_write_resume_threshold = cost;
    ts->limits.parent_write_limit            = 8 * cost;
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 2));
    tunnelHoldPressure(pqSource(&f), f.child_l, kReceiveUp);
    pqWaitForProduction(f.child_l, pqFifoRetry);
    pqReleaseParent(&f);
    frame_view_t frames[5];
    unsigned     n = parseFrames(f.capture, f.trace.capture_len, frames, 5);
#ifdef MUX_OUTPUT_CLIENT
    const unsigned first = 1;
#else
    const unsigned first = 0;
#endif
    twfRequire(n == first + 4 && frames[first].length == 1 && frames[first + 1].length == 2 &&
                   frames[first + 2].flags == kMuxFlagFlowPause && frames[first + 3].length == 4,
               "resumed source overtook old output");
    fixtureTeardown(&f);
}

static unsigned pqFairSeen[2000];
static bool     pqFairRefill;
static void     pqFairRetry(tunnel_t *t, line_t *l)
{
    pqReady(t, l);
    pq_state_t *child = lineGetState(l, pqFixture->mux);
    twfRequire(child->connection_id >= 100 && child->connection_id < 2100, "unexpected fairness child");
    pqFairSeen[child->connection_id - 100]++;
    if (pqFairRefill)
    {
        pqParentPause(pqFixture);
        pqSend(pqFixture->mux, l, makePatternPayload(pqFixture, 1));
    }
}

static input_result_t pqDiscardSink(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    discard t;
    twfRequire(! tunnelConsumerPaused(pqFixture->mux, l, ! kReceiveUp), "fairness pump wrote through Pause");
    ++pqDeliveries;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void caseParentFairness(void)
{
    twfSetCase("2000 eligible children receive opportunities across interrupted release passes and churn");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t   *ts                 = tunnelGetState(f.mux);
    const uint32_t cost               = (uint32_t) (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = 2 * cost;
    ts->limits.parent_write_resume_threshold = cost;
    ts->limits.parent_write_limit            = 4 * cost;
    pq_state_t *parent                = lineGetState(f.parent_l, f.mux);
    /* A local release must leave the fixture child held by its peer. */
    pq_state_t *fixture_child = lineGetState(f.child_l, f.mux);
    muxReactivePeerPressure(fixture_child, true);
    line_t    **children = memoryAllocate(2000 * sizeof(*children));
    children[0]                     = pqSibling(&f, parent, 100);
    pqParentSink(&f)->pqPayloadSlot = pqDiscardSink;
    memoryZero(pqFairSeen, sizeof(pqFairSeen));
    pqFairRefill = true;
    pqParentPause(&f);
    pqSend(f.mux, children[0], makePatternPayload(&f, 1));
    pqSend(f.mux, children[0], makePatternPayload(&f, 1));
    for (unsigned i = 1; i < 2000; ++i)
        children[i] = pqJoinThrottled(&f, parent, 100 + i);
    for (unsigned i = 0; i < 2000; ++i)
        pqWaitForProduction(children[i], pqFairRetry);
    for (unsigned round = 0; round < 2; ++round)
    {
        for (unsigned i = 0; i < 2000; ++i)
        {
            const unsigned before = pqRetries;
            pqReleaseParent(&f);
            twfRequire(pqRetries == before + 1 && pqOutput(&f)->sources_throttled,
                       "interrupted pass resumed an obsolete remainder");
            pqWaitForProduction(children[i], pqFairRetry);
        }
        for (unsigned i = 0; i < 2000; ++i)
            twfRequire(pqFairSeen[i] == round + 1, "list position starved a stable eligible child");
    }
    /* Two complete FIFO rounds put the first child back at the head. */
    pqDestroySibling(&f, children[0]);
    children[0]  = pqJoinThrottled(&f, parent, 100);
    pqWaitForProduction(children[0], pqFairRetry);
    pqFairRefill = false;
    pqReleaseParent(&f);
    twfRequire(pqRetries == 6000 && ! pqOutput(&f)->sources_throttled && fixture_child->child_flow.peer_flow_paused &&
                   ! fixture_child->child_flow.parent_write_paused,
               "final release erased peer gate or stranded output");
    for (unsigned i = 0; i < 2000; ++i)
        pqDestroySibling(&f, children[i]);
    memoryFree(children);
    twfRequire(parent->parent_state->local_holds.head == NULL && parent->parent_state->local_holds.count == 0,
               "local hold list retained a removed child");
    fixtureTeardown(&f);
}

static unsigned pqResumeMutationMode;
static line_t  *pqMutationSibling;
static line_t  *pqMutationAdded;
static void     pqMutationRetry(tunnel_t *t, line_t *l)
{
    pqReady(t, l);
    if (pqRetries != 1)
        return;
    pq_state_t *parent = lineGetState(pqFixture->parent_l, pqFixture->mux);
    if (pqResumeMutationMode == 0)
    {
        pqFinish(pqFixture->mux, l);
    }
    else if (pqResumeMutationMode == 1)
    {
        pqDestroySibling(pqFixture, pqMutationSibling);
        pqMutationSibling = NULL;
    }
    else if (pqResumeMutationMode == 2)
        pqRequestParentLoss(pqFixture);
    else if (pqResumeMutationMode == 3)
        pqMutationAdded = pqSibling(pqFixture, parent, 102);
    else
        twfRequire(wloopRequestQuiesce(pqFixture->env.loop), "retry could not request worker shutdown");
}

static void caseParentResumeMutation(unsigned mode)
{
    twfSetCase("nonempty release tolerates self/sibling removal, attachment, parent death and a stop request");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t   *ts                                               = tunnelGetState(f.mux);
    const uint32_t cost = (uint32_t) (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold                         = 2 * cost;
    ts->limits.parent_write_resume_threshold                        = cost;
    ts->limits.parent_write_limit                                   = 8 * cost;
    pq_state_t *parent                                              = lineGetState(f.parent_l, f.mux);
    pqMutationAdded                                                 = NULL;
    pqResumeMutationMode                                            = mode;
    lineRef(f.parent_l);
    lineRef(f.child_l);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqMutationSibling = pqJoinThrottled(&f, parent, 101);
    pqWaitForProduction(f.child_l, pqMutationRetry);
    pqWaitForProduction(pqMutationSibling, pqMutationRetry);
    pqReleaseParent(&f);
    if (mode == 2)
    {
        twfRequireLineStateZeroed(f.parent_l, f.mux, "parent death retained output state");
        pqDispatchDeferredWork(&f);
        pqMutationSibling = NULL;
    }
    else if (mode == 4)
        twfRequire(wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop) && pqRetries == 2 &&
                       ! muxOutputCharge(pqOutput(&f)),
                   "a stop request revoked an admitted sibling retry or stranded output");
    else
        twfRequire(muxOutputCharge(pqOutput(&f)) == 0, "mutation stranded retained output");
    if (pqMutationAdded)
        pqDestroySibling(&f, pqMutationAdded);
    if (pqMutationSibling)
        pqDestroySibling(&f, pqMutationSibling);
    const bool parent_dead = ! lineIsAlive(f.parent_l);
    const bool child_dead  = ! lineIsAlive(f.child_l);
    lineUnref(f.child_l);
    lineUnref(f.parent_l);
    if (parent_dead)
        f.parent_l = NULL;
    if (child_dead)
        f.child_l = NULL;
    fixtureTeardown(&f);
}

static void caseWriterDirectPause(bool transient)
{
    twfSetCase("transport Pause during a direct handoff does not throttle the source");
    pq_fixture_t f;
    pqSetup(&f);
    if (transient)
        pqToggleAt = 1;
    else
        pqPauseAt = 1;
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 0));
    muxTestSettle();
    pq_state_t *child = lineGetState(f.child_l, f.mux);
    twfRequire(pqDeliveries == 1 && tunnelConsumerPaused(f.mux, f.parent_l, ! kReceiveUp) == ! transient &&
                   ! pqHeld(f.child_l) && ! child->child_flow.parent_write_paused && ! pqOutput(&f)->sources_throttled,
               "direct handoff confused transport permission with source pressure");
    pqReleaseParent(&f);
    twfRequire(! pqHeld(f.child_l), "direct handoff left the source held");
    fixtureTeardown(&f);
}

static void caseControlIsNotWriter(void)
{
    twfSetCase("controls can close the shared gate without pausing any child");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.parent_write_pause_threshold  = 1;
    ts->limits.parent_write_resume_threshold = 0;
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    pqParentPause(&f);
    const uint8_t flags[] = {kMuxFlagFlowPause, kMuxFlagFlowResume, kMuxFlagClose};
    for (size_t i = 0; i < ARRAY_SIZE(flags); ++i)
        twfRequire(pqControl(&f, f.child_l, kTestChildCid, flags[i]), "control admission failed");
    twfRequire(pqOutput(&f)->sources_throttled && ! pqHeld(f.child_l) && ! parent->parent_state->local_holds.count &&
                   ! pqDeliveries,
               "control was misattributed as child production");
    pqReleaseParent(&f);
    twfRequire(! pqOutput(&f)->sources_throttled && ! pqHeld(f.child_l) && pqDeliveries == 3,
               "control FIFO did not settle");
    fixtureTeardown(&f);
}

static void caseWriterLowBoundary(int delta)
{
    twfSetCase("the crossing writer resumes at or below low water while the carrier is writable");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t   *ts                 = tunnelGetState(f.mux);
    const uint32_t charge             = (uint32_t) (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = 2 * charge;
    ts->limits.parent_write_resume_threshold = (uint32_t) ((int64_t) charge + delta);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 2));
    twfRequire(pqHeld(f.child_l) && pqOutput(&f)->sources_throttled, "writer missed the high-water crossing");
    pqWaitForProduction(f.child_l, pqReady);
    pqPauseAt = 2;
    pqReleaseParent(&f);
    twfRequire(pqDeliveries == 2 && pqRetries == (delta < 0 ? 0U : 1U) &&
                   pqOutput(&f)->sources_throttled == (delta < 0),
               "writer ignored low water or post-delivery Pause");
    pqReleaseParent(&f);
    twfRequire(pqRetries == 1, "writable empty parent lost its wakeup");
    fixtureTeardown(&f);
}

static void pqRetryAfterInput(tunnel_t *t, line_t *line)
{
    twfRequire(! tunnelReceiverPayloadPending(pqFixture->mux, line, ! kReceiveUp) &&
                   ! tunnelInputHeld(pqFixture->mux, line, ! kReceiveUp),
               "producer resumed before Mux consumed its parked input");
    pqReady(t, line);
}

static void caseSparseWriters(void)
{
    twfSetCase("a shared gate on 2000 children pauses only the crossing writer and later producers");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 3, 0);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    line_t     *first  = pqSibling(&f, parent, 100);
    for (unsigned cid = 101; cid < 2098; ++cid)
        discard pqSibling(&f, parent, cid);
    line_t *last = pqSibling(&f, parent, 2098);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 0));
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    sbuf_t *crossing    = makePatternPayload(&f, 2);
    sbuf_t *first_input = makePatternPayload(&f, 3);
    sbuf_t *last_input  = makePatternPayload(&f, 4);
    pqLargestAllocation = 0;
    pqObserveSnapshot   = true;
    pqSend(f.mux, f.child_l, crossing);
    muxTestSettle();
    twfRequire(pqHeld(f.child_l) && pqOutput(&f)->sources_throttled && tunnelInputHeld(f.mux, f.child_l, ! kReceiveUp),
               "crossing high water failed to isolate the active writer");
    pqSend(f.mux, first, first_input);
    pqSend(f.mux, last, last_input);
    muxTestSettle();
    twfRequire(pqHeld(f.child_l) && pqHeld(first) && pqHeld(last) && parent->parent_state->local_holds.count == 3 &&
                   muxOutputCount(pqOutput(&f)) == 3 && pqWriterWaiting(&f, first) && pqWriterWaiting(&f, last),
               "later producers were not individually parked at Mux");
    pqWaitForProduction(f.child_l, pqRetryAfterInput);
    pqWaitForProduction(first, pqRetryAfterInput);
    pqWaitForProduction(last, pqRetryAfterInput);
    pqReleaseParent(&f);
    pqObserveSnapshot = false;
    twfRequire(pqLargestAllocation < 2000 * sizeof(line_t *), "source pressure allocated a population-wide snapshot");
    twfRequire(pqRetries == 3 && pqDeliveries == 5 && ! parent->parent_state->local_holds.count &&
                   ! lineInputCost(first, ! kReceiveUp).charge && ! lineInputCost(last, ! kReceiveUp).charge,
               "release lost a parked writer or signaled an idle sibling");
    frame_view_t frames[6];
    unsigned     count = parseFrames(f.capture, f.trace.capture_len, frames, 6);
    twfRequire(count >= 5 && frames[count - 2].cid == 100 && frames[count - 2].length == 3 &&
                   frames[count - 1].cid == 2098 && frames[count - 1].length == 4,
               "parked writers lost their FIFO turns");
    fixtureTeardown(&f);
}

static line_t *pqReleaseVictims[2];
static bool    pqDetachOnly;
static void    pqKillLaterWaiters(tunnel_t *t, line_t *l)
{
    pqReady(t, l);
    twfRequire(pqRetries == 1, "destroyed or detached child was resumed");
    for (unsigned i = 0; i < 2; ++i)
    {
        line_t *victim = pqReleaseVictims[i];
        twfRequire(tunnelInputHeld(pqFixture->mux, victim, ! kReceiveUp),
                   "later sibling released before the first producer retry");
        pqFinish(pqFixture->mux, victim);
#ifdef MUX_OUTPUT_CLIENT
        if (pqDetachOnly)
            lineRef(victim);
#endif
        if (! pqDetachOnly)
            pqReleaseVictims[i] = NULL;
    }
}

static void caseWriterSiblingDeath(bool detach_only)
{
    twfSetCase("local release skips later siblings destroyed or detached by the first producer retry");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 1, 0);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    for (unsigned i = 0; i < 2; ++i)
        pqReleaseVictims[i] = pqJoinThrottled(&f, parent, 101 + i);
    pqDetachOnly = detach_only;
    pqWaitForProduction(f.child_l, pqKillLaterWaiters);
    for (unsigned i = 0; i < 2; ++i)
        pqWaitForProduction(pqReleaseVictims[i], pqKillLaterWaiters);
    pqReleaseParent(&f);
    twfRequire(pqRetries == 1 && muxChildCount(parent) == 1 && parent->parent_state->local_holds.count == 0 &&
                   muxOutputCharge(pqOutput(&f)) == 0,
               "sibling removal left registry, buffer, or callback ownership");
#ifdef MUX_OUTPUT_CLIENT
    if (detach_only)
        for (unsigned i = 0; i < 2; ++i)
        {
            twfRequire(! lineIsAlive(pqReleaseVictims[i]), "sibling survived its application and MuxClient");
            twfRequireLineStateZeroed(pqReleaseVictims[i], f.mux, "detached sibling retained mux state");
            lineUnref(pqReleaseVictims[i]);
        }
#endif
    fixtureTeardown(&f);
}

static bool pqWriterKillsParent;
static void pqRetireHeldWriter(tunnel_t *t, line_t *l)
{
    twfRequire(t == pqSource(pqFixture) && pqHeld(l), "the writer lost its pressure before retirement");
    if (pqWriterKillsParent)
    {
        pqRequestParentLoss(pqFixture);
        pqFixture->parent_l = NULL;
    }
    else
    {
        pqFinish(pqFixture->mux, l);
    }
    pqFixture->child_l = NULL;
}

static void caseHeldWriterDeath(bool parent_death)
{
    twfSetCase("a held writer can retire itself or its parent before the FIFO drains");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 1, 0);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqWriterKillsParent       = parent_death;
    pqSource(&f)->fnEstD      = pqRetireHeldWriter;
    pqParentPause(&f);
    /* Teardown verifies the final observer reference on each allocation. */
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    tunnelDownstreamEst(pqSource(&f), f.child_l);
    twfRequire(f.child_l == NULL, "destructive writer callback was lost");
    if (! parent_death)
    {
        pq_state_t *parent = lineGetState(f.parent_l, f.mux);
        twfRequire(parent->parent_state->local_holds.count == 0 && muxChildCount(parent) == 0,
                   "writer close retained membership");
        pqReleaseParent(&f);
    }
    fixtureTeardown(&f);
}

static void pqLowWaterRefill(tunnel_t *t, line_t *l)
{
    pqReady(t, l);
    twfRequire(pqDeliveries == (pqRetries == 1 ? 2U : 3U),
               "release continued above low water or waited for a nonexistent event");
    if (pqRetries == 1)
        pqSend(pqFixture->mux, l, makePatternPayload(pqFixture, 5));
}

static void caseWriterRefillAboveLowWater(void)
{
    twfSetCase("local release stops above low water and continues after FIFO progress without another event");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 4, 2);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    pqParentPause(&f);
    for (unsigned i = 1; i <= 4; ++i)
        pqSend(f.mux, f.child_l, makePatternPayload(&f, i));
    pqWaitForProduction(f.child_l, pqLowWaterRefill);
    pqWaitForProduction(pqJoinThrottled(&f, parent, 101), pqLowWaterRefill);
    pqWaitForProduction(pqJoinThrottled(&f, parent, 102), pqLowWaterRefill);
    pqReleaseParent(&f);
    twfRequire(pqRetries == 3 && pqDeliveries == 5 && parent->parent_state->local_holds.count == 0,
               "local release lost a waiter after a refill");
    frame_view_t frames[6];
    unsigned     count = parseFrames(f.capture, f.trace.capture_len, frames, 6);
#ifdef MUX_OUTPUT_CLIENT
    unsigned start = 1;
#else
    unsigned start = 0;
#endif
    twfRequire(count == start + 5, "writer refill changed wire frame count");
    for (unsigned i = 0; i < 5; ++i)
        twfRequire(frames[start + i].length == i + 1, "resumed writer overtook retained FIFO");
    fixtureTeardown(&f);
}

static void caseParentThrottleClock(void)
{
    twfSetCase("throttle episodes use 64-bit monotonic time including zero start");
    mux_parent_output_t output  = {0};
    const uint64_t      elapsed = ((uint64_t) UINT32_MAX + 1234) * 1000;
    muxParentOutputSetThrottled(&output, true, 0);
    twfRequire(muxParentOutputThrottleMS(&output, elapsed) == elapsed / 1000, "long throttle duration truncated");
    muxParentOutputSetThrottled(&output, false, elapsed);
    twfRequire(output.last_throttle_us == elapsed && muxParentOutputThrottleMS(&output, elapsed) == 0,
               "completed episode duration lost");
    muxParentOutputSetThrottled(&output, true, elapsed + 1);
    muxParentOutputSetThrottled(&output, false, elapsed + 2001);
    twfRequire(output.last_throttle_us == 2000, "repeated episode did not replace last duration");
}

static void caseParentGate(bool resume_in_pause)
{
    twfSetCase("a zero low watermark releases active producers only when empty and writable");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                  = tunnelGetState(f.mux);
    const size_t charge                      = (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = (uint32_t) (2 * charge);
    ts->limits.parent_write_resume_threshold = 0;
    ts->limits.parent_write_limit            = (uint32_t) (4 * charge);
    pq_state_t *parent               = lineGetState(f.parent_l, f.mux);
    line_t     *sibling                      = pqSibling(&f, parent, 101);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    twfRequire(! pqHeld(f.child_l) && muxOutputCharge(pqOutput(&f)) == charge && ! pqOutput(&f)->sources_throttled,
               "below high water unexpectedly held a writer");
    pqSend(f.mux, sibling, makePatternPayload(&f, 1));
    muxTestSettle();
    twfRequire(pqHeld(sibling) && ! pqHeld(f.child_l),
               "exact high water missed the crossing writer or paused an earlier writer");
    pqWaitForProduction(sibling, pqReady);
    if (resume_in_pause)
        pqReleaseParent(&f);
    else
    {
        twfRequire(tunnelInputHeld(f.mux, sibling, ! kReceiveUp) && ! tunnelInputHeld(f.mux, f.child_l, ! kReceiveUp),
                   "the shared threshold held the wrong source");
        pqSend(f.mux, f.child_l, makePatternPayload(&f, 2));
        twfRequire(pqHeld(f.child_l) && pqHeld(sibling) && pqWriterWaiting(&f, f.child_l) &&
                       muxOutputCharge(pqOutput(&f)) == 2 * charge,
                   "an earlier writer bypassed the closed gate or lost its next write");
        pqParentPause(&f);
        twfRequire(pqControl(&f, NULL, 91, kMuxFlagPong), "a writer gate blocked independent control input");
        pqWaitForProduction(f.child_l, pqReady);
        pqPauseAt = 3;
        pqReleaseParent(&f);
        twfRequire(muxOutputCharge(pqOutput(&f)) == 0 && pqOutput(&f)->sources_throttled && pqRetries == 0,
                   "empty but paused transport released sources");
        pqReleaseParent(&f);
    }
    twfRequire(pqRetries == (resume_in_pause ? 1U : 2U) && pqDeliveries == (resume_in_pause ? 2U : 4U) &&
                   ! pqOutput(&f)->sources_throttled && ! lineInputCost(f.child_l, ! kReceiveUp).charge &&
                   ! muxOutputCharge(pqOutput(&f)),
               "gate failed to settle after Resume");
    fixtureTeardown(&f);
}

static void pqRefillParent(tunnel_t *source, line_t *line)
{
    pqReady(source, line);
    if (pqRetries == 1)
    {
        pqParentPause(pqFixture);
        pqSend(pqFixture->mux, line, makePatternPayload(pqFixture, 1));
    }
}

static void caseParentGateMutation(void)
{
    twfSetCase("requested retries survive sibling deletion, renewed pressure and peer holds");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                  = tunnelGetState(f.mux);
    const size_t charge                      = (pooledBufferCharge(f.env.pool, false) + tunnelQueuedEventSize());
    ts->limits.parent_write_pause_threshold  = (uint32_t) charge;
    ts->limits.parent_write_resume_threshold = 0;
    ts->limits.parent_write_limit            = (uint32_t) (4 * charge);
    pq_state_t *parent               = lineGetState(f.parent_l, f.mux);
    line_t     *victim                       = pqSibling(&f, parent, 100);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    muxTestSettle();
    twfRequire(pqHeld(f.child_l) && ! pqHeld(victim), "writer hold leaked to its idle sibling");
    pqFinish(f.mux, victim);
    twfRequire(muxChildCount(parent) == 1, "sibling did not retire cleanly during pressure");
    pqWaitForProduction(f.child_l, pqRefillParent);
    pqWaitForProduction(pqJoinThrottled(&f, parent, 101), pqRefillParent);
    pqReleaseParent(&f);
    twfRequire(pqRetries == 1 && pqOutput(&f)->sources_throttled, "obsolete release pass woke another source");
    pqWaitForProduction(f.child_l, pqRefillParent);
    pqReleaseParent(&f);
    twfRequire(! pqOutput(&f)->sources_throttled && pqRetries == 3, "new gate did not release exactly once");
    pq_state_t *child = lineGetState(f.child_l, f.mux);
    pqParentPause(&f);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqWaitForProduction(f.child_l, pqRefillParent);
    muxReactivePeerPressure(child, true);
    muxReactivePeerPressure(child, false);
    twfRequire(child->child_flow.parent_write_paused && pqRetries == 3, "peer Resume bypassed local gate");
    muxReactivePeerPressure(child, true);
    pqReleaseParent(&f);
    twfRequire(child->child_flow.peer_flow_paused && ! child->child_flow.parent_write_paused && pqRetries == 3,
               "local release erased peer pressure");
    muxReactivePeerPressure(child, false);
    twfRequire(pqRetries == 4, "clearing both holds did not release the source once");
    fixtureTeardown(&f);
}

enum
{
    kPqPadding  = 32,
    kPqOverhead = sizeof(sbuf_t) + kSbufAllocationAlignment + kPqPadding
};

// Use the largest ordinary allocation that fits. The WW record may have
// different alignment from both the padding and the payload capacity.
static uint32_t pqFrameCharge(size_t budget)
{
    const size_t overhead = kPqOverhead + tunnelQueuedEventSize();
    twfRequire(budget >= overhead + kCpuLineCacheSize && budget <= UINT32_MAX, "invalid test frame budget");
    return (uint32_t) (budget - (budget - overhead) % kCpuLineCacheSize);
}

static sbuf_t *pqChargedBuffer(size_t budget)
{
    const size_t charge = pqFrameCharge(budget) - tunnelQueuedEventSize();
    sbuf_t      *buf    = twfTrackAcquired(sbufCreateWithPadding(charge - kPqOverhead, kPqPadding));
    twfRequire(sbufGetQueueCharge(buf) == charge, "test charge geometry is not exact");
    sbufSetLength(buf, 1);
    sbufWriteUI8(buf, 17);
    return buf;
}

static void caseParentHardLimit(bool defaults, bool shutdown)
{
    twfSetCase("parent output enforces inclusive allocation limit and releases backlog on local failure/Stop");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts = tunnelGetState(f.mux);
    if (! defaults)
    {
        ts->limits.parent_write_pause_threshold  = 8192;
        ts->limits.parent_write_resume_threshold = 0;
        ts->limits.parent_write_limit            = 16384;
    }
    const size_t threshold = ts->limits.parent_write_pause_threshold;
    const size_t limit     = ts->limits.parent_write_limit;
    pqParentPause(&f);
    pq_state_t *parent  = lineGetState(f.parent_l, f.mux);
    line_t     *sibling = pqSibling(&f, parent, 100);
    // Include enough small records for the two writers' combined charge
    // to span whole cache lines at the configured hard limit.
    const size_t small = pqFrameCharge(512);
    size_t       extra = 0;
    while ((extra + 2 * small) % kCpuLineCacheSize)
    {
        pqSend(f.mux, f.child_l, pqChargedBuffer(small));
        extra += small;
    }
    pqSend(f.mux, f.child_l, pqChargedBuffer(threshold - 256 - extra));
    twfRequire(! pqHeld(f.child_l) && ! pqOutput(&f)->sources_throttled,
               "below threshold writer changed aggregate gate");
    pqSend(f.mux, sibling, pqChargedBuffer(limit - muxOutputCharge(pqOutput(&f))));
    muxTestSettle();
    twfRequire(pqHeld(sibling) && pqOutput(&f)->sources_throttled && tunnelInputHeld(f.mux, sibling, ! kReceiveUp) &&
                   muxOutputCharge(pqOutput(&f)) == limit && ! pqDeliveries,
               "an independent eligible writer could not reach the exact hard limit");
    lineRef(f.parent_l);
    lineRef(f.child_l);
    if (shutdown)
    {
        frameQuiesce(&f);
        frameDrain(&f);
        twfRequire(f.parent_l->aborting && sibling->aborting && ! pqDeliveries && ! f.trace.next_finish &&
                       ! f.trace.prev_finish,
                   "worker drain delivered stalled output or a successful Finish");
    }
    else
    {
#ifdef MUX_OUTPUT_CLIENT
        tunnelHoldPressure(pqSource(&f), f.child_l, kReceiveUp);
#else
        parent->parent_state->keepalive = true;
        pqReceive(f.mux, f.parent_l, muxControlFrame(f.mux, f.parent_l, 99, kMuxFlagPing, false));
#endif
        muxTestSettle();
        twfRequire(f.parent_l->aborting && ! lineIsAlive(sibling) && ! pqDeliveries,
                   "an indispensable control at capacity did not fail the carrier");
    }
    twfRequireLineStateZeroed(f.parent_l, f.mux, "terminal output retained parent state");
    twfRequireLineStateZeroed(f.child_l, f.mux, "terminal output retained child state");
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(! lineIsAlive(f.parent_l), "overflow left owned parent alive");
    lineUnref(f.parent_l);
    f.parent_l = NULL;
    lineUnref(f.child_l);
#else
    twfRequire(! lineIsAlive(f.child_l), "overflow left owned child alive");
    lineUnref(f.child_l);
    f.child_l = NULL;
    lineUnref(f.parent_l);
#endif
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&f);
}

static cJSON *pqSettings(void)
{
#ifdef MUX_OUTPUT_CLIENT
    return cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":100}");
#else
    return cJSON_Parse("{}");
#endif
}

static void caseProfileConfiguration(bool credit)
{
    twfSetCase(credit ? "Credit Mux profile defaults and overrides" : "Reactive Mux profile defaults and overrides");
    enum
    {
        kKiB = 1024,
        kMiB = 1024 * kKiB
    };
    static const struct
    {
        uint32_t profile, child_mib, parent_mib, write_mib, max_children, detached_mib, detached_children;
    } profiles[] = {
        {kRamProfileS1Memory, 4, 8, 4, 128, 2, 4096},
        {kRamProfileS2Memory, 8, 32, 16, 512, 8, 5677},
        {kRamProfileM1Memory, 16, 64, 32, 1024, 16, 7258},
        {kRamProfileM2Memory, 32, 128, 64, 2048, 32, 8838},
        {kRamProfileL1Memory, 64, 256, 128, 4096, 128, 10419},
        {kRamProfileL2Memory, 128, 512, 512, 10000, 256, 12000},
    };
    const uint32_t   previous = GSTATE.ram_profile;
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kTestLargeBufferSize, kMuxFrameLength * 2);
    cJSON *settings = pqSettings();
    twfRequire(settings != NULL, "failed to create Mux settings");
    if (credit)
        cJSON_AddStringToObject(settings, "flow-control", "credit");
    node_t node = {.node_settings_json = settings};
    for (size_t i = 0; i < ARRAY_SIZE(profiles); ++i)
    {
        GSTATE.ram_profile = profiles[i].profile;
        tunnel_t *mux      = pqCreate(&node);
        twfRequire(mux != NULL, "profile-derived Mux limits were rejected");
        const pq_tstate_t *ts          = tunnelGetState(mux);
        const uint32_t     write_limit = profiles[i].write_mib * kMiB;
        twfRequire(! ts->memory_budget.limit, "RAM profile enabled a node budget without a setting");
        twfRequire(ts->flow_control == (credit ? kMuxCredit : kMuxReactive), "unexpected flow control");
        twfRequireEqualU32(ts->limits.child_buffer_limit, profiles[i].child_mib * kMiB, "child receive limit drifted");
        twfRequireEqualU32(
            ts->limits.parent_buffer_limit, profiles[i].parent_mib * kMiB, "parent receive limit drifted");
        twfRequireEqualU32(ts->limits.child_buffer_resume_threshold, 512 * kKiB, "child resume threshold drifted");
        twfRequireEqualU32(ts->limits.max_children, profiles[i].max_children, "per-parent child limit drifted");
        twfRequireEqualU32(ts->limits.parent_write_limit, write_limit, "parent write limit drifted");
        twfRequireEqualU32(ts->limits.parent_write_pause_threshold,
                           credit ? write_limit / 4U : min(write_limit / 4U, 4U * kMiB),
                           "parent pause threshold drifted");
        twfRequireEqualU32(ts->limits.parent_write_resume_threshold,
                           min(write_limit / 16U, (credit ? 4U : 2U) * kMiB),
                           "parent resume threshold drifted");
        twfRequireEqualU32(
            ts->limits.detached_buffer_limit, profiles[i].detached_mib * kMiB, "detached byte limit drifted");
        twfRequireEqualU32(
            ts->limits.detached_child_limit, profiles[i].detached_children, "detached child limit drifted");
        if (credit)
        {
            mux_credit_params_t offer;
            twfRequire(muxCreditGeometry(ts->limits.max_children,
                                         ts->limits.child_buffer_limit,
                                         ts->limits.parent_buffer_limit,
                                         bufferpoolGetLargeBufferPadding(env.pool),
                                         &offer) &&
                           muxCreditValidate(&offer),
                       "profile cannot advertise a valid credit offer with chain padding");
            twfRequireEqualU32(offer.floor, 16 * kKiB, "protected credit changed");
        }
        twfRequire(ts->keepalive, "Mux keepalive must default on");
#ifdef MUX_OUTPUT_CLIENT
        twfRequireEqualU32(ts->ping_interval_ms, 15000, "default Ping interval changed");
        twfRequireEqualU32(ts->pong_timeout_ms, 45000, "default Pong tolerance changed");
#else
        // Admission limits are independent of the detached queue budgets.
        static const uint32_t reserve_half_mib[]  = {32, 77, 122, 166, 211, 256};
        static const uint32_t fallback_children[] = {20480, 28385, 36290, 44190, 52095, 60000};
        twfRequireEqualU32(ts->max_live_children, 0, "default MuxServer aggregate child limit must be unlimited");
        twfRequireEqualU32(ts->memory_low_watermark_percent, 80, "default MuxServer memory low watermark must be 80");
        twfRequireEqualU32(ts->memory_reserve, reserve_half_mib[i] * (kMiB / 2), "MuxServer admission reserve drifted");
        twfRequireEqualU32(
            ts->memory_fallback_max_live_children, fallback_children[i], "MuxServer fallback child ceiling drifted");
        twfRequireEqualU32(ts->initial_child_idle_timeout_ms,
                           kMuxDefaultInitialChildIdleTimeoutMs,
                           "default MuxServer initial child idle timeout drifted");
        twfRequireEqualU32(ts->active_child_idle_timeout_ms,
                           kMuxDefaultActiveChildIdleTimeoutMs,
                           "default MuxServer active child idle timeout drifted");
#endif
        pqDestroy(mux, wwLifecycleProcessShutdown());
    }

    // On L2 a hard limit alone must leave this protocol's default thresholds intact.
    GSTATE.ram_profile = kRamProfileL2Memory;
    cJSON_AddNumberToObject(settings, "parent-write-buffer-limit", 8 * kMiB);
    tunnel_t *limited = pqCreate(&node);
    twfRequire((limited != NULL) == ! credit, "hard limit changed the protocol's default thresholds");
    if (limited)
    {
        const pq_tstate_t *configured = tunnelGetState(limited);
        twfRequire(configured->limits.parent_write_pause_threshold == 4U * kMiB &&
                       configured->limits.parent_write_resume_threshold == 2U * kMiB,
                   "hard limit override recalculated the L2 thresholds");
        pqDestroy(limited, wwLifecycleProcessShutdown());
    }
    cJSON_DeleteItemFromObjectCaseSensitive(settings, "parent-write-buffer-limit");

    GSTATE.ram_profile = kRamProfileS1Memory;
    cJSON_AddNumberToObject(settings, "max-children", 256);
    if (credit)
        twfRequire(pqCreate(&node) == NULL, "S1 receive budget cannot accommodate 256 protected slots");
    cJSON_AddNumberToObject(settings, "parent-buffer-limit", 16 * kMiB);
    cJSON_AddNumberToObject(settings, "child-buffer-limit", 6 * kMiB);
    cJSON_AddNumberToObject(settings, "detached-buffer-limit", 0);
    cJSON_AddNumberToObject(settings, "parent-write-buffer-limit", 6 * kMiB);
    tunnel_t *mux = pqCreate(&node);
    twfRequire(mux != NULL, "valid overrides on S1 rejected");
    const pq_tstate_t *ts = tunnelGetState(mux);
    twfRequireEqualU32(ts->limits.max_children, 256, "max-children override lost");
    twfRequireEqualU32(ts->limits.parent_buffer_limit, 16 * kMiB, "parent receive override lost");
    twfRequireEqualU32(ts->limits.child_buffer_limit, 6 * kMiB, "child receive override lost");
    twfRequireEqualU32(ts->limits.detached_buffer_limit, 0, "unlimited detached byte override lost");
    twfRequireEqualU32(ts->limits.parent_write_limit, 6 * kMiB, "write limit override lost");
    twfRequireEqualU32(ts->limits.parent_write_pause_threshold, kMiB, "write override changed default S1 pause");
    twfRequireEqualU32(
        ts->limits.parent_write_resume_threshold, 256 * kKiB, "write override changed default S1 resume");
    pqDestroy(mux, wwLifecycleProcessShutdown());
    cJSON *budget = cJSON_AddNumberToObject(settings, "memory-budget", 22 * kMiB - 1);
    twfRequire(pqCreate(&node) == NULL, "node budget ignored an effective parent limit");
    cJSON_SetInt64Value(budget, 22 * kMiB);
    mux = pqCreate(&node);
    twfRequire(mux != NULL, "node budget rejected an exact fit");
    ts = tunnelGetState(mux);
    twfRequire(ts->memory_budget.limit == 22 * kMiB && ts->memory_budget.parent_charge == 22 * kMiB,
               "node budget disagrees with overridden parent limits");
    pqDestroy(mux, wwLifecycleProcessShutdown());
    cJSON_Delete(settings);
    twfWorkerEnvTeardown(&env);
    GSTATE.ram_profile = previous;
}

static void caseParentWriteConfiguration(void)
{
    twfSetCase("both parent write settings are checked independently and used by their node instance");
    const uint32_t default_pause  = 4U << 20;
    const uint32_t default_resume = 2U << 20;
    pq_fixture_t f;
    pqSetup(&f);
    GSTATE.ram_profile = kRamProfileL2Memory;
    const char *keys[] = {"parent-write-buffer-pause-threshold", "parent-write-buffer-limit"};
    const char *bad[]  = {"0", "-1", "1.5", "2147483648", "true", "null", "\"123\"", "[]", "{}"};
    for (unsigned key = 0; key < 2; ++key)
    {
        for (unsigned i = 0; i < ARRAY_SIZE(bad); ++i)
        {
            cJSON *settings = pqSettings();
            cJSON_AddItemToObject(settings, keys[key], cJSON_Parse(bad[i]));
            node_t node = {.node_settings_json = settings};
            twfRequire(pqCreate(&node) == NULL, "malformed parent write setting accepted");
            cJSON_Delete(settings);
        }
    }
    const uint32_t pairs[][2] = {{0, 0},
                                 {8388608, 0},
                                 {0, 268435456},
                                 {pqFrameCharge(8192), pqFrameCharge(16384)},
                                 {16384, 16384},
                                 {32768, 16384},
                                 {0, 16384}};
    for (unsigned i = 0; i < ARRAY_SIZE(pairs); ++i)
    {
        cJSON *settings = pqSettings();
        for (unsigned key = 0; key < 2; ++key)
            if (pairs[i][key])
                cJSON_AddNumberToObject(settings, keys[key], pairs[i][key]);
        if (i >= 3 && pairs[i][0] != 0)
            cJSON_AddNumberToObject(settings, "parent-write-buffer-resume-threshold", 0);
        node_t    node = {.node_settings_json = settings};
        tunnel_t *mux  = pqCreate(&node);
        if (i >= 4)
            twfRequire(mux == NULL, "invalid effective threshold/limit pair accepted");
        else
        {
            twfRequire(mux != NULL, "valid parent write settings rejected");
            pq_tstate_t *ts = tunnelGetState(mux);
            twfRequire(ts->limits.parent_write_pause_threshold == (pairs[i][0] ? pairs[i][0] : default_pause) &&
                           ts->limits.parent_write_limit == (pairs[i][1] ? pairs[i][1] : 536870912),
                       "parent write independent defaults drifted");
            if (i == 0)
            {
                twfRequire(ts->limits.parent_write_resume_threshold == default_resume,
                           "default parent resume threshold drifted");
                twfRequire(ts->limits.parent_buffer_limit == 536870912, "default parent receive limit drifted");
            }
            if (i == 3)
            {
                /* Keep both instances independently indexed. No part of
                 * the original chain or parent inventory changes owners. */
                pq_tstate_t *original_ts   = tunnelGetState(f.mux);
                node.type                  = f.mux->node->type;
                node.required_padding_left = f.mux->node->required_padding_left;
                pq_fixture_t parsed        = {.mux = mux};
                frameStart(&parsed, kTestChildCid);
                pqInstallHooks(&parsed);
                pqParentPause(&parsed);
                pqSend(mux, parsed.child_l, pqChargedBuffer(8192));
                twfRequire(pqHeld(parsed.child_l) && muxOutputCharge(pqOutput(&parsed)) == pairs[i][0],
                           "runtime ignored parsed threshold");
                pqReleaseParent(&parsed);
                pqParentPause(&parsed);
                pqSend(mux, parsed.child_l, pqChargedBuffer(16384));
                twfRequire(muxOutputCharge(pqOutput(&parsed)) == pairs[i][1],
                           "runtime rejected parsed hard-limit equality");
                lineRef(parsed.parent_l);
                lineRef(parsed.child_l);
                tunnelHoldPressure(pqSource(&parsed), parsed.child_l, kReceiveUp);
                muxTestSettle();
                twfRequireLineStateZeroed(parsed.parent_l, mux, "runtime ignored parsed hard limit");
                twfRequireLineStateZeroed(parsed.child_l, mux, "parsed hard-limit cleanup retained child");
#ifdef MUX_OUTPUT_CLIENT
                twfRequire(! lineIsAlive(parsed.parent_l), "parsed limit did not close owned parent");
                lineUnref(parsed.parent_l);
                parsed.parent_l = NULL;
                lineUnref(parsed.child_l);
#else
                twfRequire(! lineIsAlive(parsed.child_l), "parsed limit did not close owned child");
                lineUnref(parsed.child_l);
                parsed.child_l = NULL;
                lineUnref(parsed.parent_l);
#endif
                twfRequire(original_ts->limits.parent_write_pause_threshold == default_pause &&
                               original_ts->limits.parent_write_resume_threshold == default_resume &&
                               original_ts->limits.parent_write_limit == 536870912,
                           "node instances shared settings");
                frameDestroy(&parsed);
                frameFixture = pqFixture = &f;
            }
            pqDestroy(mux, wwLifecycleProcessShutdown());
        }
        cJSON_Delete(settings);
    }
    fixtureTeardown(&f);
}

static void caseParentResumeConfiguration(void)
{
    twfSetCase("strict effective pause/resume/limit tuple parsing");
    pq_fixture_t f;
    pqSetup(&f);
    GSTATE.ram_profile = kRamProfileL2Memory;
    const char *bad[] = {"-1", "1.5", "2147483648", "true", "false", "null", "\"0\"", "[]", "{}"};
    for (unsigned i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        cJSON *settings = pqSettings();
        cJSON_AddItemToObject(settings, "parent-write-buffer-resume-threshold", cJSON_Parse(bad[i]));
        node_t node = {.node_settings_json = settings};
        twfRequire(pqCreate(&node) == NULL, "invalid resume type accepted");
        cJSON_Delete(settings);
    }
    const uint32_t tuples[][3] = {{1, 0, 2},
                                  {8388608, 7340032, 134217728},
                                  {INT_MAX - 1, INT_MAX - 2, INT_MAX},
                                  {2, 2, 3},
                                  {2, 3, 4},
                                  {2, 0, 2},
                                  {INT_MAX, 0, INT_MAX}};
    for (unsigned i = 0; i < ARRAY_SIZE(tuples); ++i)
    {
        cJSON *settings = pqSettings();
        cJSON_AddNumberToObject(settings, "parent-write-buffer-pause-threshold", tuples[i][0]);
        cJSON_AddNumberToObject(settings, "parent-write-buffer-resume-threshold", tuples[i][1]);
        cJSON_AddNumberToObject(settings, "parent-write-buffer-limit", tuples[i][2]);
        node_t    node = {.node_settings_json = settings};
        tunnel_t *mux  = pqCreate(&node);
        twfRequire((mux != NULL) == (i < 3), "incorrect tuple acceptance");
        if (mux)
        {
            pq_tstate_t *ts = tunnelGetState(mux);
            twfRequire(ts->limits.parent_write_resume_threshold == tuples[i][1], "explicit resume changed");
            pqDestroy(mux, wwLifecycleProcessShutdown());
        }
        cJSON_Delete(settings);
    }
    const uint32_t default_resume = 2U << 20;
    const uint32_t pauses[]       = {0,
                                     1,
                                     2,
                                     3,
                                     default_resume - 1,
                                     default_resume,
                                     default_resume + 1,
                                     4194304,
                                     8388608,
                                     16777216,
                                     33554432,
                                     134217728,
                                     268435456};
    for (unsigned i = 0; i < ARRAY_SIZE(pauses); ++i)
    {
        cJSON *settings = pqSettings();
        if (pauses[i] != 0)
            cJSON_AddNumberToObject(settings, "parent-write-buffer-pause-threshold", pauses[i]);
        node_t     node  = {.node_settings_json = settings};
        tunnel_t  *mux   = pqCreate(&node);
        const bool valid = pauses[i] == 0 || pauses[i] > default_resume;
        twfRequire((mux != NULL) == valid, "incorrect acceptance with default resume threshold");
        if (! valid)
        {
            cJSON_AddNumberToObject(settings, "parent-write-buffer-resume-threshold", 0);
            mux = pqCreate(&node);
            twfRequire(mux != NULL, "explicit zero resume did not allow a small pause threshold");
        }
        pq_tstate_t *ts = tunnelGetState(mux);
        twfRequire(ts->limits.parent_write_resume_threshold == (valid ? default_resume : 0U),
                   "resume threshold changed with the pause threshold");
        pqDestroy(mux, wwLifecycleProcessShutdown());
        cJSON_Delete(settings);
    }
    fixtureTeardown(&f);
}

static void caseParentQueuedChildClose(bool with_data)
{
    twfSetCase("encoded output survives local child Finish");
    pq_fixture_t f;
    pqSetup(&f);
    pqParentPause(&f);
    if (with_data)
    {
        sbuf_t *buf = makePatternPayload(&f, 1);
        pqSend(f.mux, f.child_l, buf);
    }
    lineRef(f.child_l);
    pqFinish(f.mux, f.child_l);
    twfRequire(pqDeliveries == 0, "child Close bypassed Pause");
    twfRequireLineStateZeroed(f.child_l, f.mux, "local Finish retained child state");
#ifndef MUX_OUTPUT_CLIENT
    twfRequire(! lineIsAlive(f.child_l), "local Finish left owned child alive");
    lineUnref(f.child_l);
    f.child_l = NULL;
#else
    lineUnref(f.child_l);
#endif
    pqReleaseParent(&f);
    twfRequire(muxOutputCharge(pqOutput(&f)) == 0, "drain leaked output charge");
    frame_view_t frames[4];
    unsigned     count = parseFrames(f.capture, f.trace.capture_len, frames, 4);
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(count == (with_data ? 3U : 2U) && frames[0].flags == kMuxFlagOpen,
               "queued close lost or duplicated Open");
#else
    twfRequire(count == (with_data ? 2U : 1U), "queued close duplicated a frame");
#endif
    twfRequire(frames[count - 1].flags == kMuxFlagClose, "Close did not follow prior output");
    fixtureTeardown(&f);
}

static line_t *pqClosingSibling;
static bool    pqOriginalCloseReturned;

static void pqFinishSiblingAfterClose(tunnel_t *t, line_t *l)
{
    twfRequire(pqOriginalCloseReturned, "parent output notified a sibling inside the original child Finish");
    twfRequire(l == pqClosingSibling, "parent output finished the wrong child");
    twfRequireLineStateZeroed(l, pqFixture->mux, "sibling Finish retained Mux line state");
#ifdef MUX_OUTPUT_CLIENT
    twfPrevFinish(t, l);
#else
    twfNextFinish(t, l);
#endif
}

#ifndef MUX_OUTPUT_CLIENT
static void pqRefusedParentOwnerFinish(tunnel_t *t, line_t *l)
{
    twfRequire(l == pqFixture->parent_l, "output refusal finished the wrong parent");
    twfPrevFinish(t, l);
}
#endif

static void caseChildCloseRefusalDefersSibling(bool sibling_closes)
{
    twfSetCase(sibling_closes ? "a sibling can close before its deferred Finish"
                              : "parent output refusal defers sibling Finish until the first child Finish returns");
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *parent      = lineGetState(f.parent_l, f.mux);
    line_t     *sibling     = pqSibling(&f, parent, 100);
    pqClosingSibling        = sibling;
    pqOriginalCloseReturned = false;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnFinishD = pqFinishSiblingAfterClose;
#else
    f.next->fnFinishU = pqFinishSiblingAfterClose;
    f.prev->fnFinishD = pqRefusedParentOwnerFinish;
#endif
    lineRef(f.parent_l);
    lineRef(f.child_l);
    lineRef(sibling);

    pqParentPause(&f);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.parent_write_limit            = pqFrameCharge(8192);
    ts->limits.parent_write_pause_threshold  = ts->limits.parent_write_limit - 1;
    ts->limits.parent_write_resume_threshold = 0;
    pqSend(f.mux, f.child_l, pqChargedBuffer(8192));
    muxTestSettle();
    twfRequire(((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted &&
                   muxOutputCharge(pqOutput(&f)) == ts->limits.parent_write_limit,
               "the accepted Data did not fill the parent");
    wloopEnterOperation();
    pqFinish(f.mux, f.child_l);
    twfRequire(lineIsAlive(sibling) && ! f.trace.next_finish && ! f.trace.prev_finish,
               "required Close refusal entered a sibling inside the original operation");
    if (sibling_closes)
        pqFinish(f.mux, sibling);
    pqOriginalCloseReturned = true;
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! lineIsAlive(f.parent_l) && f.parent_l->aborting && ! lineIsAlive(sibling),
               "Close refusal stranded a line");
    twfRequireLineStateZeroed(f.child_l, f.mux, "original child retained Mux state");
    twfRequireLineStateZeroed(f.parent_l, f.mux, "Close refusal retained parent state");
    twfRequireLineStateZeroed(sibling, f.mux, "deferred sibling retained Mux state");
#ifdef MUX_OUTPUT_CLIENT
    twfRequireEqualU32(f.trace.prev_finish, sibling_closes ? 0U : 1U, "sibling Finish was lost or duplicated");
    twfRequireEqualU32(f.trace.next_finish, 0, "output refusal reported successful carrier Finish");
#else
    twfRequireEqualU32(f.trace.next_finish, sibling_closes ? 0U : 1U, "sibling Finish was lost or duplicated");
    twfRequireEqualU32(f.trace.prev_finish, 0, "output refusal reported successful carrier Finish");
#endif
    twfRequire(pqDeliveries == 0, "a refused Close reached the paused transport");
    lineUnref(sibling);
    lineUnref(f.child_l);
    lineUnref(f.parent_l);
    f.child_l  = NULL;
    f.parent_l = NULL;
    fixtureTeardown(&f);
}

static void caseParentAdmissionArithmetic(void)
{
    twfSetCase("a writable parent still accounts for every frame and its WW record");
    const size_t record = tunnelQueuedEventSize();
    twfRequire(! muxOutputFits(SIZE_MAX - 4, 5, 1, record, SIZE_MAX) &&
                   ! muxOutputFits(0, 0, SIZE_MAX, record, SIZE_MAX) &&
                   muxOutputFits(0, 8192, 2, record, 8192 + 2 * record) &&
                   ! muxOutputFits(0, 8192, 2, record, 8192 + 2 * record - 1),
               "carrier charge arithmetic lost a record or wrapped");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.parent_write_pause_threshold  = 1;
    ts->limits.parent_write_resume_threshold = 0;
    ts->limits.parent_write_limit            = pqFrameCharge(8192);
    pqSend(f.mux, f.child_l, pqChargedBuffer(8192));
    muxTestSettle();
    twfRequire(pqDeliveries == 1 && ! muxOutputCount(pqOutput(&f)), "exact-fit writable admission did not drain");
    --ts->limits.parent_write_limit;
    pqSend(f.mux, f.child_l, pqChargedBuffer(8192));
    muxTestSettle();
    twfRequire(pqDeliveries == 1 && ! lineIsAlive(f.parent_l) && f.parent_l->aborting,
               "a writable carrier accepted an established oversized frame");
    fixtureTeardown(&f);
}

/* A larger allocation at the next carrier hop must still fit the
 * very same direction. Keep the application bytes identical. */
static input_result_t pqExpandCarrier(tunnel_t *relay, line_t *line, input_t *incoming)
{
    sbuf_t *buf      = inputTake(incoming);
    sbuf_t *expanded = pqChargedBuffer(8192);
    sbufSetLength(expanded, sbufGetLength(buf));
    sbufWriteBuf(expanded, buf, sbufGetLength(buf));
    lineReuseBuffer(line, buf);
    if (kReceiveUp)
        tunnelPrevDownstreamPayload(relay, line, expanded);
    else
        tunnelNextUpstreamPayload(relay, line, expanded);
    return kInputReady;
}

static void caseCarrierExpansion(bool shortage)
{
    twfSetCase("a transformed carrier frame shares its hard bound and reservation through final delivery");
    pq_fixture_t f;
    pqSetup(&f);
    // Construct a second carrier after configuring the exact production
    // limits. The original, unmetered carrier is no longer needed.
    tunnelFailLine(f.mux, f.parent_l);
    muxTestSettle();
    pq_tstate_t   *ts                        = tunnelGetState(f.mux);
    const uint32_t limit                     = pqFrameCharge(8192) - shortage;
    ts->limits.parent_write_limit            = limit;
    ts->limits.parent_write_pause_threshold  = 4096;
    ts->limits.parent_write_resume_threshold = 1024;
    mux_memory_budget_t *budget              = &ts->memory_budget;
    const uint64_t       reservation         = (uint64_t) ts->limits.parent_buffer_limit + limit;
    muxMemoryBudgetInit(budget, reservation, ts->limits.parent_buffer_limit, limit);
    twfRequire(muxMemoryReserveParent(budget, NULL), "could not reserve the expansion carrier");
    f.parent_l                      = frameParent(&f);
    f.child_l                       = frameChild(&f, f.parent_l, kTestChildCid, true);
    f.relay->pqPayloadSlot          = pqExpandCarrier;
    pqParentSink(&f)->pqPayloadSlot = pqCapture;
    twf_payload_gate_t gate         = {0};
    wloopEnterOperation();
    pqSend(f.mux, f.child_l, pqChargedBuffer(512));
    twfParkPayload(&gate, pqParentSink(&f), f.parent_l, ! kReceiveUp);
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    if (shortage)
    {
        twfRequire(! lineIsAlive(f.parent_l) && f.parent_l->aborting && ! f.trace.capture_len,
                   "a later hop exceeded the hard carrier charge");
    }
    else
    {
        twfRequire(muxOutputCharge(pqOutput(&f)) == limit && pqOutput(&f)->sources_throttled &&
                       ! tunnelReceiverPayloadPending(f.mux, f.parent_l, ! kReceiveUp) &&
                       tunnelReceiverPayloadPending(pqParentSink(&f), f.parent_l, ! kReceiveUp) &&
                       atomicLoadU64Relaxed(&budget->used) == reservation,
                   "the transformed record escaped charge or failed to close admission");
        tunnelCloseFrom(f.mux, f.parent_l);
        muxTestSettle();
        twfRequire(! lineTunnelIsAttached(f.parent_l, f.mux) && lineIsAlive(f.parent_l) &&
                       atomicLoadU64Relaxed(&budget->used) == limit,
                   "retiring Mux released the surviving carrier reservation");
        twfReleasePayload(&gate);
        muxTestSettle();
        twfRequire(! lineIsAlive(f.parent_l) && ! f.parent_l->aborting && f.trace.capture_len == kMuxFrameLength + 1 &&
                       f.capture[kMuxFrameLength] == 17,
                   "final handoff lost the transformed frame or finish");
    }
    twfRequire(! atomicLoadU64Relaxed(&budget->used), "carrier settlement left a node reservation");
    fixtureTeardown(&f);
}

/* The framing fixtures build an empty parent directly, bypassing selection
 * and server Init. Give that parent the same reservation as a real admission. */
static void pqBudgetFixtureParent(pq_fixture_t *f, unsigned parents)
{
    pq_tstate_t         *ts     = tunnelGetState(f->mux);
    pq_state_t          *parent = lineGetState(f->parent_l, f->mux);
    mux_memory_budget_t *budget = &ts->memory_budget;
    const uint64_t       charge = (uint64_t) ts->limits.parent_buffer_limit + ts->limits.parent_write_limit;
    muxMemoryBudgetInit(budget, parents * charge, ts->limits.parent_buffer_limit, ts->limits.parent_write_limit);
    twfRequire(muxMemoryReserveParent(budget, NULL), "failed to reserve fixture parent");
    parent->parent_state->memory_charge =
        muxMemoryInitParent(budget, &parent->parent_state->receive->budget, ts->limits.parent_buffer_limit, false);
}

static void caseQueueLimitCloseCannotReenterChild(bool node_budget)
{
    twfSetCase(node_budget ? "node reservation bounds attached queues before parsing ends"
                           : "incoming queue-limit Close cannot notify or close its destroyed child twice");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                  = tunnelGetState(f.mux);
    ts->limits.parent_write_pause_threshold  = 1;
    ts->limits.parent_write_resume_threshold = 0;
    pq_state_t *parent               = lineGetState(f.parent_l, f.mux);
    pq_state_t *child                = lineGetState(f.child_l, f.mux);
    const uint32_t limit                     = (uint32_t) decodedCost(f.env.pool, 1) - 1;
    setReceiveLimits(parent,
                     &ts->limits,
                     node_budget ? ts->limits.child_buffer_limit : limit,
                     node_budget ? limit : ts->limits.parent_buffer_limit);
    if (node_budget)
        pqBudgetFixtureParent(&f, 1);
    child->open_frame_submitted = true;
    line_t *sibling             = pqSibling(&f, parent, 100);
    pqParentPause(&f);
    lineRef(f.child_l);
    wloopEnterOperation();
    twfRequire(! queueDecoded(child, makePatternPayload(&f, 1)) && f.child_l->aborting && ! pqHeld(sibling),
               "queue-limit rejection held a surviving child");
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequireLineStateZeroed(f.child_l, f.mux, "queue-limit victim state survived Close");
    twfRequire(! pqHeld(sibling) && pqOutput(&f)->sources_throttled && ! tunnelInputHeld(f.mux, sibling, ! kReceiveUp),
               "a required Close paused an idle sibling or left the writer open");
    pqSend(f.mux, sibling, pqChargedBuffer(512));
    muxTestSettle();
    twfRequire(pqHeld(sibling) && pqWriterWaiting(&f, sibling), "the sibling's first write did not wait behind Close");
#ifndef MUX_OUTPUT_CLIENT
    lineUnref(f.child_l);
    f.child_l = NULL;
#else
    lineUnref(f.child_l);
#endif
    pqWaitForProduction(sibling, pqReady);
    pqReleaseParent(&f);
    twfRequire(pqRetries == 1, "parent low water did not release the deferred sibling Pause");
    frame_view_t   frames[2];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 2);
    twfRequire(count == 2 && frames[0].flags == kMuxFlagClose && frames[0].cid == kTestChildCid &&
                   frames[1].flags == kMuxFlagData && frames[1].cid == 100 && frames[1].length == 1 &&
                   frames[1].data[0] == 17,
               "required Close and the sibling's write did not arrive once in order");
    fixtureTeardown(&f);
}

/* The prefix elicits a reply that fills the paused writer. Its producer
 * closes while the writer is held and the rest of the DATA is missing. */
static input_result_t pqReplyOnReceive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
#ifdef MUX_OUTPUT_CLIENT
    twfRecordPrevPayload(t, l, buf);
    if (l == pqFixture->child_l)
        tunnelNextUpstreamPayload(t, l, makePatternPayload(pqFixture, 1));
#else
    twfRecordNextPayload(t, l, buf);
    if (l == pqFixture->child_l)
        tunnelPrevDownstreamPayload(t, l, makePatternPayload(pqFixture, 1));
#endif
    return kInputReady;
}

static void caseChildCloseKeepsParentParsing(void)
{
    twfSetCase("close during an incomplete DATA body discards its suffix and continues with a sibling frame");
    pq_fixture_t f;
    pqSetup(&f);
    pqStartStreamingChild(&f);
    pq_tstate_t *ts                  = tunnelGetState(f.mux);
    ts->limits.parent_write_pause_threshold  = 1;
    ts->limits.parent_write_resume_threshold = 0;
    pq_state_t *parent               = lineGetState(f.parent_l, f.mux);
    pq_state_t *child                = lineGetState(f.child_l, f.mux);
#ifdef MUX_OUTPUT_CLIENT
    child->open_frame_submitted = true;
    f.prev->fnPayloadD          = pqReplyOnReceive;
#else
    discard child;
    f.next->fnPayloadU = pqReplyOnReceive;
#endif
    line_t *sibling = pqSibling(&f, parent, 100);
    pqParentPause(&f);
    lineRef(f.child_l);

    sbuf_t *prefix = makePatternPayload(&f, kMuxFrameLength + 1);
    writeFrameHeader(sbufGetMutablePtr(prefix), 3, kMuxFlagData, kTestChildCid);
    sbufGetMutablePtr(prefix)[kMuxFrameLength] = 17;
    pqReceive(f.mux, f.parent_l, prefix);
    muxTestSettle();
    twfRequire(pqHeld(f.child_l), "the reply failed to hold its source");
    pqFinish(f.mux, f.child_l);
    muxTestSettle();
    twfRequire(pqChildDeliveries(&f) == 1 && ! lineIsAlive(f.child_l),
               "child did not close after receiving the available prefix");
    sbuf_t  *suffix = makePatternPayload(&f, 2 + kMuxFrameLength + 1);
    uint8_t *data   = sbufGetMutablePtr(suffix);
    data[0]         = 0xff;
    data[1]         = 0xff;
    writeFrameHeader(data + 2, 1, kMuxFlagData, 100);
    data[2 + kMuxFrameLength] = 34;
    pqReceive(f.mux, f.parent_l, suffix);

    twfRequire(lineIsAlive(f.parent_l) && ! lineIsAlive(f.child_l), "retiring the held child also closed its parent");
    twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0, "complete sibling frame remained stranded");
    twfRequire(pqChildDeliveries(&f) == 2 && f.trace.capture_len == 2 && f.capture[0] == 17 && f.capture[1] == 34,
               "sibling payload was not delivered immediately and intact");
    twfRequire(muxChildQueueUsage(parent->parent_state).charge == 0,
               "closed child's incoming queue charge was retained");

    pqDispatchDeferredWork(&f);
    lineUnref(f.child_l);
    f.child_l = sibling;
    fixtureTeardown(&f);
}

#if WW_HAVE_SPLICE
#include "fixtures/protocols/splice_source.h"
#include "splice_buffer.h"
#include <sys/ioctl.h>

static unsigned pqSpliceParentDeliveries;
static unsigned pqSpliceChildDeliveries;
static int      pqExpectSpliceChild;
static uint32_t pqExpectedChildLength;
static uint32_t pqDeliveredChildBytes;
static int      pqExpectedPipe;

static sbuf_t *pqSpliceBytes(pq_fixture_t *f, const uint8_t *bytes, uint32_t length)
{
    sbuf_t *buf = length == 0 ? twfTrackAcquired(sbufCreateSplice(bufferpoolGetSpliceBufferPadding(f->env.pool)))
                              : bufferpoolGetSpliceBuffer(f->env.pool);
    twfRequire(buf != NULL, "failed to allocate private-pipe fixture");
    const int fd     = sbufSpliceMetadata(buf).pipefd[1];
    uint32_t  offset = 0;
    while (offset < length)
    {
        ssize_t n = write(fd, bytes + offset, length - offset);
        if (n < 0 && errno == EINTR)
            continue;
        twfRequire(n > 0, "private pipe could not hold the complete fixture payload");
        offset += (uint32_t) n;
    }
    buf->capacity = buf->initial_headroom + length;
    sbufSetLength(buf, length);
    return buf;
}

/* Cardinality/compaction input is independent of the destination inventory. */
static sbuf_t *pqIndependentSpliceByte(pq_fixture_t *f, uint8_t byte, uint32_t minimum_capacity)
{
    sbuf_t *input =
        twfTrackAcquired(testSpliceSourceBuffer(bufferpoolGetSpliceBufferPadding(f->env.pool), minimum_capacity));
    twfRequire(write(sbufSpliceMetadata(input).pipefd[1], &byte, 1) == 1,
               "retained source fixture could not hold its payload");
    input->capacity = input->initial_headroom + 1;
    sbufSetLength(input, 1);
    return input;
}

static sbuf_t *pqSplicePattern(pq_fixture_t *f, uint32_t length)
{
    uint8_t bytes[128];
    twfRequire(length <= sizeof(bytes), "splice pattern fixture is too large");
    for (uint32_t i = 0; i < length; ++i)
        bytes[i] = patternByte(i);
    return pqSpliceBytes(f, bytes, length);
}

static int      pqParentPipeFDs[2];
static unsigned pqParentPipeFDCount;

static void pqObserveSplice(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if ((buf->flags & kSbufFlagSplice) != 0)
    {
        ++pqSpliceParentDeliveries;
        twfRequire(pqParentPipeFDCount == 0 || pqSpliceParentDeliveries <= pqParentPipeFDCount,
                   "parent emitted an unexpected private pipe");
        const int expected = pqParentPipeFDCount == 0 ? pqExpectedPipe : pqParentPipeFDs[pqSpliceParentDeliveries - 1U];
        twfRequire(sbufSpliceMetadata(buf).pipefd[0] == expected,
                   "parent output replaced or reordered the original private pipe");
        buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    }
    pqObserveCarrier(t, l, buf);
}

static input_result_t pqSpliceParentSink(tunnel_t *t, line_t *line, input_t *input)
{
    pqObserveSplice(t, line, inputTake(input));
    return kInputReady;
}

static input_result_t pqSpliceChildSink(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    discard t;
    ++pqSpliceChildDeliveries;
    const bool opaque = (buf->flags & kSbufFlagSplice) != 0;
    twfRequire(pqExpectSpliceChild < 0 || opaque == (pqExpectSpliceChild != 0),
               "decoded child representation violates its delivery contract");
    if (opaque)
    {
        twfRequire(pqExpectedPipe < 0 || sbufSpliceMetadata(buf).pipefd[0] == pqExpectedPipe,
                   "direct child delivery replaced the original private pipe");
        buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    }
    const uint32_t length = sbufGetLength(buf);
    twfRequire(length > 0 && length <= pqExpectedChildLength - pqDeliveredChildBytes, "decoded stream length changed");
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(((const uint8_t *) sbufGetRawPtr(buf))[i] == patternByte(pqDeliveredChildBytes + i),
                   "decoded child payload differs from the pipe input");
    pqDeliveredChildBytes += length;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void pqSetSpliceSinks(pq_fixture_t *f)
{
    // Both endpoints used here accept private pipes, including WW extraction.
    f->chain->supports_splice = true;
    pqSpliceParentDeliveries = pqSpliceChildDeliveries = 0;
    pqDeliveredChildBytes                              = 0;
    pqParentPipeFDCount                                = 0;
    pqMaterializedBodyBytes                            = 0;
    pqParentSink(f)->pqPayloadSlot                     = pqSpliceParentSink;
#ifdef MUX_OUTPUT_CLIENT
    f->prev->fnPayloadD                                                     = pqSpliceChildSink;
    ((pq_state_t *) lineGetState(f->child_l, f->mux))->open_frame_submitted = true;
#else
    f->next->fnPayloadU = pqSpliceChildSink;
#endif
}

static void pqUnblockDecodedChild(pq_fixture_t *f)
{
    frameUnblock(f, f->child_l);
    muxTestSettle();
}

/* Exercise the real node callbacks, not only the shared wire helpers. */
static void caseSpliceDecodedFrames(bool paused, bool header_in_pipe, uint32_t length)
{
    twfSetCase("complete Mux frames preserve eligible pipes for forwarding and paused retention");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pq_state_t *child  = lineGetState(f.child_l, f.mux);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    if (paused)
        frameBlock(&f, f.child_l);
    uint8_t wire[kMuxFrameLength + 64];
    writeFrameHeader(wire, length, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < length; ++i)
        wire[kMuxFrameLength + i] = patternByte(i);
    sbuf_t *input = header_in_pipe ? pqSpliceBytes(&f, wire, kMuxFrameLength + length)
                                   : pqSpliceBytes(&f, wire + kMuxFrameLength, length);
    if (! header_in_pipe)
    {
        sbufShiftLeft(input, kMuxFrameLength);
        sbufWrite(input, wire, kMuxFrameLength);
    }
    pqExpectedPipe        = sbufSpliceMetadata(input).pipefd[0];
    pqExpectedChildLength = length;
    pqExpectSpliceChild   = length != 0;
    const size_t cost = sbufGetQueueCharge(input) + tunnelQueuedEventSize() - (header_in_pipe ? kMuxFrameLength : 0);
    pqReceive(f.mux, f.parent_l, input);
    /* For a paused frame only the eight-byte wire header, when originally in
     * the pipe, may have been read. The body remains untouched until Resume. */
    if (paused)
        twfRequire(pqMaterializedBodyBytes == (header_in_pipe ? kMuxFrameLength : 0U),
                   "eligible decoded retention materialized body bytes before Resume");
    twfRequire((tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0),
               "complete frame remained in the carrier stream");
    if (paused && length != 0)
    {
        twfRequire(! pqSpliceChildDeliveries && frameQueued(f.child_l) == 1, "blocked child did not retain one pipe");
        requireEqualCharge(frameCost(child->l).charge, cost, "paused splice frame omitted its queue-capacity charge");
        requireEqualCharge(muxChildQueueUsage(parent->parent_state).charge,
                           cost,
                           "attached-parent aggregate omitted queued splice capacity");

        if (pqExpectedPipe >= 0)
        {
            int available = -1;
            twfRequire(ioctl(pqExpectedPipe, FIONREAD, &available) == 0 && available == (int) length,
                       "eligible queued frame consumed its private body before Resume");
        }
        else
            twfRequire(length == 0, "nonempty queued source lacked a private pipe");
        pqUnblockDecodedChild(&f);
        twfRequire(frameCost(child->l).charge == 0 && muxChildQueueUsage(parent->parent_state).charge == 0,
                   "Resume did not settle child and parent queue charges");
    }
    twfRequire(pqSpliceChildDeliveries == (length != 0) && pqDeliveredChildBytes == length,
               "nonempty DATA was lost or empty DATA produced a callback");
    twfRequire(frameCost(child->l).charge == 0 && muxChildQueueUsage(parent->parent_state).charge == 0,
               "empty or drained DATA retained a charge");
    fixtureTeardown(&f);
}

static sbuf_t *pqTinyCarrierByte(pq_fixture_t *f, uint32_t index, bool splice_input)
{
    const uint8_t byte = patternByte(index);
    if (splice_input)
        return pqIndependentSpliceByte(f, byte, 1);
    sbuf_t *buf = bufferpoolGetSmallBuffer(f->env.pool);
    sbufSetLength(buf, 1);
    sbufWriteUI8(buf, byte);
    return buf;
}

static void caseSpliceManyIncompleteFragments(bool splice_input, bool complete, bool paused_child)
{
    twfSetCase("tiny carrier fragments stream immediately or wait in the parser for a paused child");
    pq_fixture_t f;
    pqSetup(&f);
    pqStartStreamingChild(&f);
    pqSetSpliceSinks(&f);
    pq_state_t *parent            = lineGetState(f.parent_l, f.mux);
    pq_state_t *child             = lineGetState(f.child_l, f.mux);
    if (paused_child)
        tunnelHoldInput(pqSource(&f), f.child_l, kReceiveUp);
    const uint32_t payload_length = 160;
    sbuf_t        *header         = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(header, kMuxFrameLength);
    writeFrameHeader(sbufGetMutablePtr(header), payload_length, kMuxFlagData, kTestChildCid);
    pqExpectedChildLength = payload_length;
    pqExpectSpliceChild   = -1;
    pqExpectedPipe        = -1;
    pqReceive(f.mux, f.parent_l, header);
    const uint32_t received = complete ? payload_length : payload_length - 1U;
    for (uint32_t n = 1; n <= received; ++n)
    {
        pqReceive(f.mux, f.parent_l, pqTinyCarrierByte(&f, n - 1U, splice_input));
        // A paused child's frame waits in the parser until its last byte, then queues as one entry.
        const bool kept   = paused_child && n != payload_length;
        const bool queued = paused_child && ! kept;
        twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == (kept ? n : 0) &&
                       (kept || parent->parent_state->assembly_charge == 0),
                   "available DATA fragments left or remained in the parent parser");
        twfRequire(pqDeliveredChildBytes == (paused_child ? 0 : n), "available bytes did not stream immediately");
        twfRequire(frameQueued(child->l) == (queued ? 1U : 0U) && frameCost(child->l).bytes == (queued ? n : 0),
                   "paused child did not retain its frame as one entry");
        if (queued && splice_input)
        {
            // The tiny pipes join one retained pipe without reading any body bytes.
            twfRequire(pqMaterializedBodyBytes == 0 && frameQueued(f.child_l) == 1,
                       "blocked splice frame was materialized or split across pipes");
            pqExpectSpliceChild = 1;
        }
        twfRequire(muxChildQueueUsage(parent->parent_state).charge == frameCost(child->l).charge,
                   "streaming fragments lost aggregate queue accounting");
    }
    if (paused_child)
        tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
    muxTestSettle();
    twfRequire(pqDeliveredChildBytes == received && frameCost(child->l).charge == 0 &&
                   muxChildQueueUsage(parent->parent_state).charge == 0 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "available fragments did not drain before frame completion or retained charge");
    fixtureTeardown(&f);
}

// One parent read, as NIO delivers it: a private pipe while the inventory lasts, otherwise ordinary storage.
static sbuf_t *pqCarrierRead(pq_fixture_t *f, const uint8_t *bytes, uint32_t length, bool splice_input)
{
    sbuf_t *buf = splice_input ? bufferpoolGetSpliceBuffer(f->env.pool) : NULL;
    if (buf == NULL)
    {
        buf = bufferpoolGetLargeBuffer(f->env.pool);
        memoryCopy(sbufGetMutablePtr(buf), bytes, length);
        sbufSetLength(buf, length);
        return buf;
    }
    for (uint32_t offset = 0; offset < length;)
    {
        const ssize_t n = write(sbufSpliceMetadata(buf).pipefd[1], bytes + offset, length - offset);
        if (n < 0 && errno == EINTR)
            continue;
        twfRequire(n > 0, "private pipe could not hold the carrier read");
        offset += (uint32_t) n;
    }
    buf->capacity = buf->initial_headroom + length;
    sbufSetLength(buf, length);
    return buf;
}

/* MSS-sized reads of maximal DATA frames for a paused child on the RAM_HIGH pool tiers
 * (4 KiB small, 64 KiB medium, 128 KiB large). Retaining every read as its own entry
 * charged a whole tier per read and closed the child far below its byte limit; each
 * frame must stay in the parser until it ends and then retain as one entry near its
 * byte cost. */
static void casePausedSplitFramesRetainWholeEntries(bool splice_input)
{
    twfSetCase("paused child retains split DATA frames as one entry each and drains a kept body on Resume");
    enum
    {
        kSplitFrames = 3,
        kSplitRead   = 1448,
        kSplitKept   = 10 * kSplitRead,
        kSplitWire   = kMuxFrameLength + kMuxMaxDataFrameLength,
    };
    g_pool_size  = LARGE_BUFFER_SIZE_RAM_HIGH;
    g_small_size = SMALL_BUFFER_SIZE;
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pq_tstate_t *ts        = tunnelGetState(f.mux);
    pq_state_t  *parent    = lineGetState(f.parent_l, f.mux);
    pq_state_t  *child     = lineGetState(f.child_l, f.mux);
    const size_t payload   = (size_t) kSplitFrames * kMuxMaxDataFrameLength;
    setReceiveLimits(parent, &ts->limits, (uint32_t) (2U * payload), ts->limits.parent_buffer_limit);
    tunnelHoldInput(pqSource(&f), f.child_l, kReceiveUp);
    pqExpectedChildLength  = (uint32_t) payload + kMuxMaxDataFrameLength;
    pqExpectSpliceChild    = -1;
    pqExpectedPipe         = -1;
#ifndef MUX_OUTPUT_CLIENT
    atomicStoreRelaxed(&ts->live_children_count, 1);
    child->child_slot_reserved = true;
    twfRequire(muxserverEnsureChildIdleTable(f.mux, child->l), "failed to create the fixture child idle table");
    twfRequire(muxserverArmChildIdle(f.mux, child), "failed to register child idle timeout");
#endif

    // kSplitFrames retained frames, then one more whose start is kept for Resume.
    const uint32_t wire_length = (kSplitFrames + 1U) * kSplitWire;
    uint8_t       *wire        = memoryAllocate(wire_length);
    for (uint32_t i = 0; i < wire_length; ++i)
    {
        const uint32_t frame = i / kSplitWire;
        const uint32_t at    = i % kSplitWire;
        if (at == 0)
            writeFrameHeader(wire + i, kMuxMaxDataFrameLength, kMuxFlagData, kTestChildCid);
        if (at >= kMuxFrameLength)
            wire[i] = patternByte(frame * kMuxMaxDataFrameLength + at - kMuxFrameLength);
    }
    const uint32_t kept_end = kSplitFrames * kSplitWire + kMuxFrameLength + kSplitKept;
    uint32_t       pos      = 0;
    while (pos < kept_end)
    {
        // End a carrier read three bytes into the next header. The first
        // maximum DATA frame mixes a resident prefix, a pipe and ordinary input.
        const uint32_t end    = pos < kSplitWire + 3U ? kSplitWire + 3U : kept_end;
        const uint32_t length = min((uint32_t) kSplitRead, end - pos);
        sbuf_t        *read;
        if (splice_input && pos == 0)
        {
            const uint32_t prefix = kMuxFrameLength + 5U;
            read                  = pqSpliceBytes(&f, wire + prefix, length - prefix);
            memoryCopy(sbufShiftLeft(read, prefix), wire, prefix);
        }
        else
            read = pqCarrierRead(&f, wire + pos, length, splice_input && pos != kSplitRead);
        pqReceive(f.mux, f.parent_l, read);
        pos += length;
        if (pos == kSplitWire + 3U)
            twfRequire(frameQueued(child->l) == 1 && tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 3,
                       "maximum DATA consumed the next partial header");
        twfRequire(child->is_child && child->parent == parent,
                   "split frames closed the paused child far below its byte limit");
#ifndef MUX_OUTPUT_CLIENT
        twfRequire(child->child_has_payload_activity, "kept bytes did not refresh the paused child's idle timeout");
#endif
    }
    const size_t retained = frameCost(child->l).bytes;
    twfRequire(retained == payload && frameQueued(child->l) == kSplitFrames,
               "split frames were not retained as one entry per frame");
    twfRequire(frameCost(child->l).charge * 100U <= retained * 101U &&
                   muxChildQueueUsage(parent->parent_state).charge == frameCost(child->l).charge,
               "split-frame retention was charged above its bytes");
    twfRequire(pqDeliveredChildBytes == 0 && tunnelInputBytes(parent->t, parent->l, kReceiveUp) == kSplitKept,
               "the incomplete frame left the parser for the paused child");

    // Resume drains the retained frames, then the kept body, in stream order.
    tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
    muxTestSettle();
    twfRequire(pqDeliveredChildBytes == payload + kSplitKept && frameCost(child->l).charge == 0 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "Resume did not deliver the retained frames and the kept body");
    while (pos < wire_length)
    {
        const uint32_t length    = min((uint32_t) kSplitRead, wire_length - pos);
        const uint32_t delivered = pqDeliveredChildBytes;
        pqReceive(f.mux, f.parent_l, pqCarrierRead(&f, wire + pos, length, splice_input));
        pos += length;
        twfRequire(pqDeliveredChildBytes == delivered + length,
                   "resumed child did not receive available bytes at once");
    }
    memoryFree(wire);
    fixtureTeardown(&f);
    g_pool_size  = kTestLargeBufferSize;
    g_small_size = kTwfDefaultSmallBufferSize;
}

static void caseSpliceIncompleteCarrier(void)
{
    twfSetCase("splice input waits only for headers and forwards every available DATA body fragment");
    for (uint32_t split = 0; split <= 32; ++split)
    {
        pq_fixture_t f;
        pqSetup(&f);
        pqStartStreamingChild(&f);
        pqSetSpliceSinks(&f);
        uint8_t wire[40];
        writeFrameHeader(wire, 32, kMuxFlagData, kTestChildCid);
        for (uint32_t i = 0; i < 32; ++i)
            wire[kMuxFrameLength + i] = patternByte(i);
        pqExpectedChildLength = 32;
        pqExpectSpliceChild   = -1;
        pqExpectedPipe        = -1;
        pqReceive(f.mux, f.parent_l, pqSpliceBytes(&f, wire, split));
        pq_state_t *parent = lineGetState(f.parent_l, f.mux);
        twfRequire(pqDeliveredChildBytes == (split > kMuxFrameLength ? split - kMuxFrameLength : 0) &&
                       tunnelInputBytes(parent->t, parent->l, kReceiveUp) == (split < kMuxFrameLength ? split : 0),
                   "incomplete header escaped or available splice body was retained");

        sbuf_t *rest        = pqSpliceBytes(&f, wire + split, sizeof(wire) - split);
        pqExpectedPipe      = split <= 8 ? sbufSpliceMetadata(rest).pipefd[0] : -1;
        pqExpectSpliceChild = true;
        pqReceive(f.mux, f.parent_l, rest);
        twfRequire(pqDeliveredChildBytes == 32 && ! tunnelInputBytes(parent->t, parent->l, kReceiveUp),
                   "fragmented splice frame failed to finish in FIFO order");
        fixtureTeardown(&f);
    }
}

static void caseSpliceParentOutput(bool paused)
{
    twfSetCase("splice parent output obeys Pause, control ordering and queue-capacity limits");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
#ifdef MUX_OUTPUT_CLIENT
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = false;
#endif
    if (paused)
        pqParentPause(&f);
    sbuf_t *input       = pqSplicePattern(&f, 32);
    pqExpectedPipe      = sbufSpliceMetadata(input).pipefd[0];
    pqParentPipeFDs[0]  = pqExpectedPipe;
    pqParentPipeFDCount = 1;
    const size_t cost   = sbufGetQueueCharge(input) + tunnelQueuedEventSize();
    pqSend(f.mux, f.child_l, input);
    if (paused)
    {
        twfRequire(muxOutputCount(pqOutput(&f)) == 1 && pqDeliveries == 0,
                   "parent failed to retain its original pipe or wrote through Pause");
        requireEqualCharge(
            muxOutputCharge(pqOutput(&f)), cost, "parent splice output omitted logical capacity from queue charge");
        twfRequire(pqMaterializedBodyBytes == 0, "paused parent materialized its body");
        int available = -1;
        twfRequire(ioctl(pqExpectedPipe, FIONREAD, &available) == 0 && available == 32,
                   "queued parent body was consumed before Resume");
        twfRequire(pqControl(&f, f.child_l, kTestChildCid, kMuxFlagFlowPause),
                   "interleaved control could not enter paused output");
        sbuf_t *second      = pqSplicePattern(&f, 17);
        pqParentPipeFDs[1]  = sbufSpliceMetadata(second).pipefd[0];
        pqParentPipeFDCount = 2;
        pqSend(f.mux, f.child_l, second);
        twfRequire(pqMaterializedBodyBytes == 0,
                   "interleaved control consumed a queued body or changed queue accounting");
        twfRequire(ioctl(pqParentPipeFDs[1], FIONREAD, &available) == 0 && available == 17,
                   "second queued parent body was consumed before Resume");
        pqPauseAt = 1;
        pqReleaseParent(&f);
        twfRequire(pqDeliveries == 1 && muxOutputCharge(pqOutput(&f)) != 0,
                   "Pause during pipe drain lost residual ownership or allowed another Payload");
        pqPauseAt = 0;
        pqReleaseParent(&f);
        twfRequire(muxOutputCharge(pqOutput(&f)) == 0 && pqSpliceParentDeliveries == 2,
                   "queued output did not drain and settle its retained pipes");
    }
    else
        twfRequire(pqSpliceParentDeliveries == 1, "writable output unnecessarily materialized a fitting pipe body");
    frame_view_t frames[5];
    uint32_t     n = parseFrames(f.capture, f.trace.capture_len, frames, 5);
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(frames[0].flags == kMuxFlagOpen, "splice first output lost Open-before-Data");
    const uint32_t first = 1;
#else
    const uint32_t first = 0;
#endif
    twfRequire(n == first + (paused ? 3U : 1U) && frames[first].length == 32,
               "splice parent encoding changed frame boundaries");
    for (uint32_t i = 0; i < 32; ++i)
        twfRequire(frames[first].data[i] == patternByte(i), "splice parent output changed bytes");
    if (paused)
        twfRequire(frames[first + 1].flags == kMuxFlagFlowPause && frames[first + 2].length == 17,
                   "parent control overtook or interrupted retained Data");
    fixtureTeardown(&f);
}

static void caseSpliceWaitingCancellation(void)
{
    twfSetCase("canceling a capacity waiter consumes its pipe once without a carrier write");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pqParentPause(&f);
    sbuf_t      *input                       = pqSplicePattern(&f, 32);
    const int    fd                          = sbufSpliceMetadata(input).pipefd[0];
    const size_t cost                        = sbufGetQueueCharge(input);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.parent_write_limit            = (uint32_t) (cost + tunnelQueuedEventSize() + pqFrameCharge(512) - 1);
    ts->limits.parent_write_pause_threshold  = pqFrameCharge(512) + 1;
    pqSend(f.mux, f.child_l, pqChargedBuffer(512));
    ts->limits.parent_write_resume_threshold = 0;
    pqSend(f.mux, f.child_l, input);
    int available = -1;
    twfRequire(! pqDeliveries && pqWriterWaiting(&f, f.child_l) &&
                   lineInputCost(f.child_l, ! kReceiveUp).charge == cost + tunnelInputSegmentSize() &&
                   ioctl(fd, FIONREAD, &available) == 0 && available == 32,
               "a capacity waiter lost the deferred pipe");
    tunnelFailLine(f.mux, f.parent_l);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! lineIsAlive(f.parent_l) && ! pqDeliveries &&
                   ioctl(fd, FIONREAD, &available) == 0 && ! available,
               "carrier loss consumed the deferred pipe incorrectly");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&f);
}
#endif

#if WW_HAVE_SPLICE
/* Exercise real admission and drain/discard/detach after enabling bounded
 * retention. Ordinary and incomplete-carrier regressions remain independent. */

static input_result_t pqAccountingChildSink(tunnel_t *t, line_t *l, input_t *input)
{
    discard pqSpliceChildSink(t, l, input);
    twfRequire(! frameCost(l).charge && ! frameQueued(l), "popped child charge was not released before callback");
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(l->directions[kReceiveUp].budget);
    twfRequire(! usage.bytes && ! usage.charge, "budget still charged a popped child payload");
    return kInputReady;
}

static void caseAccountedSpliceLifecycle(unsigned detach, bool discard_queue)
{
    twfSetCase("accounted child pipes settle through attached/detached drain and discard");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqAccountingChildSink;
#else
    f.next->fnPayloadU = pqAccountingChildSink;
#endif
    pq_state_t *child  = lineGetState(f.child_l, f.mux);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);

    sbuf_t *buf           = pqSplicePattern(&f, 32);
    pqExpectedPipe        = sbufSpliceMetadata(buf).pipefd[0];
    pqExpectedChildLength = 32;
    pqExpectSpliceChild   = true;
    const size_t cost     = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();

    twfRequire(queueDecoded(child, buf), "real child admission rejected a within-budget pipe");
    twfRequire(frameQueued(f.child_l) == 1 && frameCost(child->l).charge == cost &&
                   muxChildQueueUsage(parent->parent_state).charge == cost && pqMaterializedBodyBytes == 0,
               "real admission replaced a pipe, read its body, or published incorrect resource counters");

    lineRef(f.child_l);
    if (detach)
    {
        lineRef(f.parent_l);
        if (detach == 2)
        {
            uint8_t invalid[kMuxFrameLength];
            writeFrameHeader(invalid, kMuxMaxDataFrameLength + 1U, kMuxFlagData, kTestChildCid);
            pqReceive(f.mux, f.parent_l, pqSpliceBytes(&f, invalid, sizeof(invalid)));
        }
        else
            closeFrameEndpoint(pqParentSink(&f), f.parent_l);
        twfRequireLineStateZeroed(f.parent_l, f.mux, "parent loss retained its own state");
#ifdef MUX_OUTPUT_CLIENT
        twfRequire(! lineIsAlive(f.parent_l), "parent loss did not destroy the owned client parent");
#endif
        lineUnref(f.parent_l);
#ifdef MUX_OUTPUT_CLIENT
        f.parent_l = NULL;
#endif
        pq_tstate_t *ts = tunnelGetState(f.mux);
        twfRequire(! lineTunnelIsAttached(f.child_l, f.mux) && f.child_l->backlog_count == 2 &&
                       frameCost(f.child_l).charge == cost &&
                       bufferbudgetGetUsage(&ts->worker_states[0].reactive.detached).charge == cost,
                   "detachment released the pending pipe or charged its following Finish");
    }
    int available = -1;
    twfRequire(ioctl(pqExpectedPipe, FIONREAD, &available) == 0 && available == 32 && pqSpliceChildDeliveries == 0,
               "queued child pipe was materialized or delivered before Resume");
    if (discard_queue)
        pqFinish(f.mux, f.child_l);
    else
        pqUnblockDecodedChild(&f);

    twfRequire(pqSpliceChildDeliveries == (discard_queue ? 0U : 1U),
               "child settlement delivered the wrong number of frames");
#ifndef MUX_OUTPUT_CLIENT
    const bool child_dead = ! lineIsAlive(f.child_l);
#endif
    twfRequire(frameCost(f.child_l).charge == 0, "child cleanup retained queue capacity charge");
    lineUnref(f.child_l);
#ifndef MUX_OUTPUT_CLIENT
    if (child_dead)
        f.child_l = NULL;
#endif
    fixtureTeardown(&f);
}

static void caseAccountedSpliceLimitRefusal(void)
{
    twfSetCase("transactional parent charge refusal publishes no pipe cost and consumes no body");
    pq_fixture_t f;
    pqSetup(&f);

    sbuf_t   *buf                    = pqSplicePattern(&f, 32);
    sbuf_t   *original               = buf;
    const int fd                     = sbufSpliceMetadata(buf).pipefd[0];
    const size_t limit                  = sbufGetQueueCharge(buf) + tunnelQueuedEventSize() - 1;
    twfRequire(! muxOutputFits(0, sbufGetQueueCharge(buf), 1, tunnelQueuedEventSize(), limit),
               "exceeded charge limit admitted a pipe");
    int available = -1;
    twfRequire(buf == original && ! muxOutputCharge(pqOutput(&f)) && ! muxOutputCount(pqOutput(&f)) &&
                   ioctl(fd, FIONREAD, &available) == 0 && available == 32,
               "failed parent admission changed candidate ownership, body, or resource counters");
    lineReuseBuffer(f.child_l, buf);
    fixtureTeardown(&f);
}
#endif

#if WW_HAVE_SPLICE
static bool pqHaveMaximumPipe(pq_fixture_t *f)
{
    sbuf_t    *pipe      = bufferpoolGetSpliceBuffer(f->env.pool);
    const bool available = pipe != NULL && sbufSpliceMetadata(pipe).pipe_capacity >= kMuxMaxDataFrameLength;
    if (pipe != NULL)
        bufferpoolReuseBuffer(f->env.pool, pipe);
    if (! available)
        fprintf(stderr, "SKIP: maximum Mux splice wrapper/batch requires a real 1048576-byte pipe\n");
    return available;
}

static input_result_t pqMaximumFittingSink(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    twfRequire(pqMaterializedBodyBytes == 0 && (buf->flags & kSbufFlagSplice) != 0,
               "fitting maximum splice path materialized the body before delivery");
    pqObserveSplice(t, l, buf); // Sink verification reads are intentionally excluded above.
    return kInputReady;
}

static void caseMaximumFittingSplice(void)
{
    twfSetCase("a maximum fitting splice body stays in its original wrapper without materialization");
    pq_fixture_t f;
    pqSetup(&f);
    if (! pqHaveMaximumPipe(&f))
    {
        fixtureTeardown(&f);
        return;
    }
    f.capture                = memoryReAllocate(f.capture, kMuxMaxBufferedFrameLength);
    f.trace.capture          = f.capture;
    f.trace.capture_capacity = kMuxMaxBufferedFrameLength;
    pqSetSpliceSinks(&f);
    pqParentSink(&f)->pqPayloadSlot = pqMaximumFittingSink;
    uint8_t *bytes                  = memoryAllocate(kMuxMaxDataFrameLength);
    for (uint32_t i = 0; i < kMuxMaxDataFrameLength; ++i)
        bytes[i] = patternByte(i);
    sbuf_t *input  = pqSpliceBytes(&f, bytes, kMuxMaxDataFrameLength);
    pqExpectedPipe = sbufSpliceMetadata(input).pipefd[0];
    pqSend(f.mux, f.child_l, input);
    frame_view_t frame[1];
    twfRequire(pqDeliveries == 1 && parseFrames(f.capture, f.trace.capture_len, frame, 1) == 1 &&
                   frame[0].length == kMuxMaxDataFrameLength &&
                   memcmp(frame[0].data, bytes, kMuxMaxDataFrameLength) == 0,
               "maximum fitting splice frame was split or corrupted");
    memoryFree(bytes);
    fixtureTeardown(&f);
}
#endif

#include "mux_bounded_retention_cases.h"
#include "mux_splice_batch_cases.h"

static void caseChildPauseWithoutQueuedData(void)
{
    twfSetCase("only lasting child pressure reaches the peer, even with no queued data");
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *child = lineGetState(f.child_l, f.mux);
#ifdef MUX_OUTPUT_CLIENT
    child->open_frame_submitted = true;
#endif
    // A hold and release in the same turn leave no wire history.
    wloopEnterOperation();
    tunnelHoldPressure(pqSource(&f), f.child_l, kReceiveUp);
    twfRequire(tunnelConsumerPaused(f.mux, f.child_l, kReceiveUp) && ! pqDeliveries,
               "a child hold was delayed or synchronously sent a control");
    tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(! tunnelConsumerPaused(f.mux, f.child_l, kReceiveUp) && ! child->flow_paused_sent && ! pqDeliveries,
               "transient child pressure leaked onto the wire");

    tunnelHoldPressure(pqSource(&f), f.child_l, kReceiveUp);
    tunnelHoldPressure(pqSource(&f), f.child_l, kReceiveUp);
    frame_view_t frames[2];
    twfRequire(tunnelConsumerPaused(f.mux, child->l, kReceiveUp) && child->flow_paused_sent &&
                   frameQueued(child->l) == 0 && parseFrames(f.capture, f.trace.capture_len, frames, 2) == 1 &&
                   frames[0].flags == kMuxFlagFlowPause && frames[0].cid == kTestChildCid,
               "child hold waited for buffered data or sent duplicate FlowPause");
    tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
    tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
    twfRequire(! tunnelConsumerPaused(f.mux, child->l, kReceiveUp) && ! child->flow_paused_sent &&
                   parseFrames(f.capture, f.trace.capture_len, frames, 2) == 2 &&
                   frames[1].flags == kMuxFlagFlowResume && frames[1].cid == kTestChildCid,
               "child release lost or duplicated its matching FlowResume");
    fixtureTeardown(&f);
}

#ifdef MUX_OUTPUT_CLIENT
static unsigned pqOpeningPauseMode;

static input_result_t pqOpeningPauseSink(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    if (sbufIsSplice(buf))
        buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    pqObserveCarrier(t, l, buf);
    if (pqDeliveries != 1)
        return kInputReady;
    switch (pqOpeningPauseMode)
    {
    case 3:
        tunnelReleaseInput(pqFixture->prev, pqFixture->child_l, false);
        break;
    case 4:
        tunnelHoldPressure(pqFixture->prev, pqFixture->child_l, false);
        break;
    case 5:
        pqRequestChildClose(pqFixture);
        break;
    case 6:
        closeFrameEndpoint(t, l);
        break;
    }
    return kInputReady;
}

static void caseClientPauseBeforeOpen(unsigned representation, unsigned mode)
{
    twfSetCase("MuxClient reconciles pre-Open Pause across ordinary/splice submission and reentrant callbacks");
    pq_fixture_t f;
    pqSetup(&f);
#if WW_HAVE_SPLICE
    if (representation == 2 && ! pqHaveMaximumPipe(&f))
    {
        fixtureTeardown(&f);
        return;
    }
#endif
    const uint32_t length           = representation == 2 ? kMuxMaxDataFrameLength + 3U : 17U;
    f.capture                       = memoryReAllocate(f.capture, length + 128U);
    f.trace.capture                 = f.capture;
    f.trace.capture_capacity        = length + 128U;
    pqParentSink(&f)->pqPayloadSlot = pqOpeningPauseSink;
    pqOpeningPauseMode              = mode;
    pq_state_t *child               = lineGetState(f.child_l, f.mux);
    tunnelHoldPressure(f.prev, f.child_l, false);
    twfRequire(tunnelConsumerPaused(f.mux, child->l, kReceiveUp) && ! child->flow_paused_sent && pqDeliveries == 0,
               "child emitted FlowPause before its Open");
    if (mode == 1)
        pqParentPause(&f);
    if (mode == 2)
        tunnelReleaseInput(f.prev, f.child_l, false);
    lineRef(f.parent_l);
    lineRef(f.child_l);
    sbuf_t *input;
#if WW_HAVE_SPLICE
    if (representation == 2)
    {
        pqBatchLength = length;
        input         = pqLargeSplice(&f);
    }
    else if (representation == 1)
        input = pqSplicePattern(&f, length);
    else
#endif
        input = makePatternPayload(&f, length);
    pqSend(f.mux, f.child_l, input);
    muxTestSettle();
    const bool expect_pause = mode == 0 || mode == 1 || mode == 4;
    if (mode == 1)
    {
        twfRequire(pqDeliveries == 0 && child->flow_paused_sent,
                   "paused parent did not retain the pre-Open FlowPause after Open/Data");
        pqReleaseParent(&f);
    }
    frame_view_t   frames[8];
    unsigned       count       = parseFrames(f.capture, f.trace.capture_len, frames, ARRAY_SIZE(frames));
    const unsigned data_frames = representation == 2 && mode != 6 ? 2U : 1U;
    twfRequire(count == 1U + data_frames + expect_pause + (mode == 5) && frames[0].flags == kMuxFlagOpen,
               "pre-Open Pause lost, duplicated, or reordered a control frame");
    uint32_t offset = 0;
    for (unsigned i = 1; i <= data_frames; ++i)
    {
        twfRequire(frames[i].flags == kMuxFlagData && frames[i].cid == kTestChildCid,
                   "pre-Open FlowPause overtook admitted Data");
        for (uint32_t j = 0; j < frames[i].length; ++j)
            twfRequire(frames[i].data[j] == patternByte(offset++), "pre-Open Pause changed payload bytes");
    }
    if (mode != 6)
        twfRequire(offset == length, "pre-Open Pause lost admitted payload");
    if (expect_pause)
    {
        twfRequire(frames[count - 1].flags == kMuxFlagFlowPause && child->flow_paused_sent,
                   "paused child did not signal the peer immediately after Open/Data");
        tunnelReleaseInput(f.prev, f.child_l, false);
        twfRequire(! child->flow_paused_sent, "resumed child retained its sent-pause latch");
        count = parseFrames(f.capture, f.trace.capture_len, frames, ARRAY_SIZE(frames));
        twfRequire(count == data_frames + 3U && frames[count - 1].flags == kMuxFlagFlowResume,
                   "pre-Open Pause did not receive its matching FlowResume");
    }
    if (mode == 5)
        twfRequire(! lineIsAlive(f.child_l) && frames[count - 1].flags == kMuxFlagClose,
                   "reentrant child close emitted a late FlowPause");
    if (mode == 6)
        twfRequire(! lineIsAlive(f.parent_l), "reentrant parent loss left its owned line alive");
    const bool parent_dead = ! lineIsAlive(f.parent_l);
    const bool child_dead  = ! lineIsAlive(f.child_l);
    lineUnref(f.parent_l);
    lineUnref(f.child_l);
    if (parent_dead)
        f.parent_l = NULL;
    if (child_dead)
        f.child_l = NULL;
    fixtureTeardown(&f);
}
#endif

/* Boundary inputs use low-profile receive geometry and independent wire bytes. */
static void pqReceiveBytes(pq_fixture_t *f, const uint8_t *bytes, uint32_t length)
{
    sbuf_t *input = bufferpoolGetBestFit(f->env.pool, length, bufferpoolGetLargeBufferPadding(f->env.pool));
    memoryCopy(sbufGetMutablePtr(input), bytes, length);
    sbufSetLength(input, length);
    pqReceive(f->mux, f->parent_l, input);
}

static void pqFinishDetachedSibling(tunnel_t *t, line_t *l)
{
    twfRequire(pqOriginalCloseReturned, "detached limit sent sibling Finish inside the parent's close");
#ifdef MUX_OUTPUT_CLIENT
    twfPrevFinish(t, l);
#else
    twfNextFinish(t, l);
#endif
}

static void pqLoseFixtureParent(pq_fixture_t *f, line_t *parent)
{
#ifdef MUX_OUTPUT_CLIENT
    closeFrameEndpoint(f->next, parent);
#else
    closeFrameEndpoint(f->prev, parent);
#endif
}

static void caseDetachedLimitBeforeDeferredResume(bool count_limit)
{
    twfSetCase(count_limit ? "detached count limit rejects a paused sibling at parent loss"
                           : "detached byte limit rejects a paused sibling at parent loss");
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *parent  = lineGetState(f.parent_l, f.mux);
    pq_state_t *blocked = lineGetState(f.child_l, f.mux);
    line_t     *ready             = pqSibling(&f, parent, 100);
    blocked->open_frame_submitted = true;
    frameBlock(&f, f.child_l);
    uint8_t input[kMuxFrameLength + 1U];
    appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 0x7b);
    pqReceiveBytes(&f, input, sizeof(input));
    const size_t charge = frameCost(blocked->l).charge;
    twfRequire(charge > 0 && charge <= UINT32_MAX, "paused child did not retain a measurable queue charge");
    pq_tstate_t *ts           = tunnelGetState(f.mux);
    ts->limits.detached_buffer_limit = count_limit ? kMuxDetachedLimitUnlimited : (uint32_t) charge;
    ts->limits.detached_child_limit  = count_limit ? 1 : kMuxDetachedLimitUnlimited;

    pqOriginalCloseReturned = false;
    lineRef(f.child_l);
    lineRef(ready);
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnFinishD = pqFinishDetachedSibling;
#else
    f.next->fnFinishU = pqFinishDetachedSibling;
#endif
    wloopEnterOperation();
    pqLoseFixtureParent(&f, f.parent_l);
    twfRequire(lineIsAlive(f.child_l) && lineIsAlive(ready) && ! f.trace.next_finish && ! f.trace.prev_finish,
               "parent loss nested a sibling callback");
    pqOriginalCloseReturned = true;
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && f.child_l->aborting && ! lineIsAlive(ready) &&
                   ! frameCost(f.child_l).charge && ! pqChildDeliveries(&f) &&
                   f.trace.next_finish + f.trace.prev_finish == 1 && ! ts->worker_states[0].reactive.bindings,
               "strict detached quota displaced a writable sibling or retained rejected bytes");
    twfRequireLineStateZeroed(f.child_l, f.mux, "limit rejection retained blocked child state");
    twfRequireLineStateZeroed(ready, f.mux, "parent loss retained writable sibling state");
    lineUnref(f.child_l);
    lineUnref(ready);
    f.child_l = NULL;
    fixtureTeardown(&f);
}

static line_t  *pqQuotaWriter;
static bool     pqReblockDetached;
static unsigned pqQuotaWriterCalls;

static input_result_t pqReapplyPauseDuringTerminalData(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
#ifdef MUX_OUTPUT_CLIENT
    twfRecordPrevPayload(t, line, buf);
#else
    twfRecordNextPayload(t, line, buf);
#endif
    if (line == pqQuotaWriter && ++pqQuotaWriterCalls == 1 && pqReblockDetached)
        frameBlock(pqFixture, line);
    return kInputReady;
}

static void caseOverlappingParentLossQuota(bool count_limit, bool reblock)
{
    twfSetCase(count_limit ? "overlapping parent loss counts newly blocked services"
                           : "overlapping parent loss charges newly blocked bytes");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts = tunnelGetState(f.mux);
    pqBudgetFixtureParent(&f, 2);
    twfRequire(muxMemoryReserveParent(&ts->memory_budget, NULL), "second parent failed to reserve capacity");
#ifdef MUX_OUTPUT_CLIENT
    line_t *second_parent                                                 = frameParent(&f);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    f.prev->fnFinishD                                                     = pqFinishDetachedSibling;
#else
    line_t *second_parent = frameParent(&f);
    f.next->fnFinishU     = pqFinishDetachedSibling;
#endif
    line_t *parents[]  = {f.parent_l, second_parent};
    line_t *children[] = {f.child_l,
                          pqSibling(&f, lineGetState(parents[0], f.mux), 100),
                          pqSibling(&f, lineGetState(parents[1], f.mux), 101),
                          pqSibling(&f, lineGetState(parents[1], f.mux), 102)};
    for (unsigned i = 0; i < ARRAY_SIZE(children); ++i)
    {
        lineRef(children[i]);
        pq_state_t *child = lineGetState(children[i], f.mux);
        frameBlock(&f, children[i]);
        for (unsigned n = 0; n < (i == 0 ? 1U : 2U); ++n)
        {
            sbuf_t *data               = makePatternPayload(&f, 1);
            sbufGetMutablePtr(data)[0] = (uint8_t) ('A' + i);
            muxMakeMuxFrame(data, child->connection_id, kMuxFlagData);
            pqReceive(f.mux, parents[i / 2], data);
        }
    }

    // A holds one record and B holds two. Once B is writable, either
    // C or D can fit alongside A, but the next arrival reaches the limit.
    const size_t           cost   = frameCost(children[0]).charge;
    mux_reactive_worker_t *worker = &ts->worker_states[0].reactive;
    twfRequire(cost && 4 * cost <= UINT32_MAX, "invalid quota fixture cost");
    ts->limits.detached_child_limit  = count_limit ? 3 : 0;
    ts->limits.detached_buffer_limit = count_limit ? 0 : (uint32_t) (4 * cost);
    pqQuotaWriter                    = children[1];
    pqQuotaWriterCalls               = 0;
    pqReblockDetached                = reblock;
    f.trace.capture_len              = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqReapplyPauseDuringTerminalData;
#else
    f.next->fnPayloadU = pqReapplyPauseDuringTerminalData;
#endif

    pqOriginalCloseReturned = false;
    pqLoseFixtureParent(&f, parents[0]);
    muxTestSettle();
    twfRequire(worker->detached_count == 2 && worker->blocked_count == 2 && worker->blocked_charge == 3 * cost &&
                   atomicLoadU64Relaxed(&ts->memory_budget.used) == ts->memory_budget.parent_charge + 3 * cost,
               "first loss freed a live binding or charged it twice");
    wloopEnterOperation();
    frameUnblock(&f, pqQuotaWriter);
    twfRequire(worker->blocked_count == 1 && worker->blocked_charge == cost &&
                   bufferbudgetGetUsage(&worker->detached).charge == 3 * cost && ! pqQuotaWriterCalls,
               "eligibility did not remove the blocked quota while retaining the queued reservation");
    pqLoseFixtureParent(&f, parents[1]);
    pqOriginalCloseReturned = true;
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    const unsigned kept = lineIsAlive(children[2]) ? 2 : 3;
    twfRequire(pqQuotaWriterCalls == (reblock ? 1U : 2U) && pqQuotaWriter->aborting == reblock &&
                   ! lineIsAlive(pqQuotaWriter) && lineIsAlive(children[0]) &&
                   (lineIsAlive(children[2]) != lineIsAlive(children[3])) && children[5 - kept]->aborting &&
                   worker->blocked_count == 2 && worker->detached_count == 2 && worker->blocked_charge == 3 * cost &&
                   atomicLoadU64Relaxed(&ts->memory_budget.used) == worker->blocked_charge,
               "later loss or reblocking displaced an older service or retained a failed transfer");
    frameUnblock(&f, children[0]);
    frameUnblock(&f, children[kept]);
    muxTestSettle();
    twfRequire(! atomicLoadU64Relaxed(&ts->memory_budget.used) && ! worker->detached_count,
               "node retained a reservation after detached drain");
    const uint8_t expected[] = {'B', 'B', 'A', (uint8_t) ('A' + kept), (uint8_t) ('A' + kept)};
    twfRequire(f.trace.capture_len == sizeof(expected) - reblock &&
                   memcmp(f.capture, expected + reblock, sizeof(expected) - reblock) == 0,
               "overlapping parent loss dropped admitted sibling DATA or forwarded rejected bytes");
    for (unsigned i = 0; i < ARRAY_SIZE(children); ++i)
    {
        twfRequire(! lineIsAlive(children[i]) && twfLineRefCount(children[i]) == 2,
                   "overlapping parent loss did not settle each child");
        lineUnref(children[i]);
    }
    f.child_l = NULL;
    fixtureTeardown(&f);
}

typedef enum
{
    kSiblingCloseOnly,
    kSiblingPausedDataAndClose,
    kSiblingWritableDataAndClose,
    kSiblingWritableDataOnly,
    kSiblingWritablePartialData,
} pq_returned_input_t;

static line_t             *pqRelatedChild;
static pq_returned_input_t pqReturnedInput;
static size_t              pqReturnedBytesDelivered;
static const uint8_t       pqReturnedBytes[] = {17, 41, 63, 119};

static input_result_t pqReceiveBeforeSiblingFinish(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(pqOriginalCloseReturned && l == pqClosingSibling,
               "returned DATA reached a sibling during the original Close or on the wrong child");
    const sbuf_read_view_t view = sbufGetResidentView(buf);
    twfRequire(view.length != 0 && view.length <= sizeof(pqReturnedBytes) - pqReturnedBytesDelivered &&
                   memcmp(view.data, pqReturnedBytes + pqReturnedBytesDelivered, view.length) == 0,
               "returned sibling DATA was lost, duplicated, or delivered out of order");
    pqReturnedBytesDelivered += view.length;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void pqFinishRelatedSibling(tunnel_t *t, line_t *l)
{
    const size_t expected[] = {0, 2, 2, 3, 4};
    twfRequire(pqReturnedBytesDelivered == expected[pqReturnedInput],
               "deferred peer Close overtook the sibling's admitted bytes");
    pqFinishSiblingAfterClose(t, l);
    // The child-side group can close another member in response to losing this
    // sibling. That member still writes its Close through the original parent.
    pqFinish(pqFixture->mux, pqRelatedChild);
}

static input_result_t pqReplyToChildClose(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t       *buf = inputTake(incoming);
    pq_fixture_t *f = pqFixture;
    twfRequire(l == f->parent_l, "child Close used the wrong parent");
    /* A dispatch root can drive the reply before returning to the test.
     * The carrier can only run after the original Finish frame is gone. */
    twfRequire(! pqOriginalCloseReturned && ! lineIsAlive(f->child_l),
               "carrier entered the original child's active close");
    twfRequireLineStateZeroed(f->child_l, f->mux, "original Mux slot was live during the carrier write");
    pqRecord(t, l, buf);
    frame_view_t frame[1];
    twfRequire(parseFrames(f->capture, f->trace.capture_len, frame, ARRAY_SIZE(frame)) == 1 &&
                   frame[0].flags == kMuxFlagClose && frame[0].cid == kTestChildCid,
               "the returned peer Close must follow the original child's actual Close frame");

    // The full-duplex transport can return an independently arriving peer Close
    // for the other stream while the original child's Close is being written.
    const pq_state_t *sibling = lineGetState(pqClosingSibling, f->mux);
    uint8_t           reply[2 * kMuxFrameLength + 2U];
    uint32_t          offset = 0;
    if (pqReturnedInput != kSiblingCloseOnly)
    {
        const unsigned body_length = pqReturnedInput == kSiblingWritablePartialData ? 3U : 2U;
        writeFrameHeader(reply, body_length, kMuxFlagData, sibling->connection_id);
        memoryCopy(reply + kMuxFrameLength, pqReturnedBytes, 2);
        offset = kMuxFrameLength + 2U;
    }
    if (pqReturnedInput != kSiblingWritableDataOnly && pqReturnedInput != kSiblingWritablePartialData)
        offset = appendInputFrame(reply, offset, sibling->connection_id, kMuxFlagClose, 0, 0);
    pqParentSink(f)->pqPayloadSlot = pqSink;
    pqReceiveBytes(f, reply, offset);
    twfRequire(! pqReturnedBytesDelivered && lineIsAlive(pqClosingSibling),
               "carrier reply entered a sibling before the handoff returned");
    pqOriginalCloseReturned = true;
    return kInputReady;
}

static void caseChildCloseDefersReturnedInput(pq_returned_input_t input)
{
    static const char *const names[] = {
        "returned peer Close waits for the original child Finish",
        "paused sibling delivers admitted DATA before deferred peer Close",
        "writable sibling delivers returned DATA after original Finish and before peer Close",
        "open sibling preserves FIFO for DATA arriving during and after original Finish",
        "writable sibling delivers a later frame prefix before more carrier input"};
    twfSetCase(names[input]);
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *parent       = lineGetState(f.parent_l, f.mux);
    line_t     *sibling      = pqSibling(&f, parent, 100);
    line_t     *related      = pqSibling(&f, parent, 101);
    pqClosingSibling         = sibling;
    pqRelatedChild           = related;
    pqOriginalCloseReturned  = false;
    pqReturnedInput          = input;
    pqReturnedBytesDelivered                                              = 0;
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    if (input == kSiblingPausedDataAndClose)
    {
        pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
        frameBlock(&f, sibling);
    }
    if (input == kSiblingWritablePartialData)
    {
        /* MuxServer delivers its first DATA frame whole. Exercise the later
         * streaming path after the sibling actually consumed a complete frame. */
        const twf_trace_t before = f.trace;
        uint8_t           first[kMuxFrameLength + 1U];
        appendInputFrame(first, 0, 100, kMuxFlagData, 1, 0xaa);
        pqReceiveBytes(&f, first, sizeof(first));
        twfRequire(f.trace.capture_len == before.capture_len + 1 && f.capture[before.capture_len] == 0xaa,
                   "sibling did not consume its first DATA frame before the close");
        f.trace = before;
    }
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnFinishD  = pqFinishRelatedSibling;
    f.prev->fnPayloadD = pqReceiveBeforeSiblingFinish;
#else
    f.next->fnFinishU  = pqFinishRelatedSibling;
    f.next->fnPayloadU = pqReceiveBeforeSiblingFinish;
#endif
    pqParentSink(&f)->pqPayloadSlot = pqReplyToChildClose;
    lineRef(f.child_l);
    lineRef(sibling);
    lineRef(related);

    pqFinish(f.mux, f.child_l);
    twfRequire(pqOriginalCloseReturned, "carrier did not receive the Close");
    twfRequireLineStateZeroed(f.child_l, f.mux, "the original child retained Mux state after Finish returned");
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(! lineIsAlive(f.child_l), "source close left the application alive");
#else
    twfRequire(! lineIsAlive(f.child_l), "MuxServer returned from Finish with its original child alive");
#endif
    if (input == kSiblingPausedDataAndClose || input == kSiblingWritableDataOnly ||
        input == kSiblingWritablePartialData)
        twfRequire(lineIsAlive(sibling), "the peer closed a sibling still owing a write or waiting for Close");

    if (input == kSiblingPausedDataAndClose)
        frameUnblock(&f, sibling);
    if (input == kSiblingWritableDataOnly || input == kSiblingWritablePartialData)
    {
        uint8_t  suffix[2 * kMuxFrameLength + 2U];
        unsigned offset = 0;
        if (input == kSiblingWritablePartialData)
        {
            pqDispatchDeferredWork(&f);
            twfRequire(pqReturnedBytesDelivered == 2, "partial sibling DATA stalled waiting for more carrier input");
            suffix[offset++] = pqReturnedBytes[2];
        }
        const uint8_t tail = input == kSiblingWritablePartialData ? pqReturnedBytes[3] : pqReturnedBytes[2];
        offset             = appendInputFrame(suffix, offset, 100, kMuxFlagData, 1, tail);
        offset             = appendInputFrame(suffix, offset, 100, kMuxFlagClose, 0, 0);
        pqReceiveBytes(&f, suffix, offset);
    }
    pqDispatchDeferredWork(&f);
    twfRequire(! lineIsAlive(sibling), "the returned peer Close did not settle the sibling");
    twfRequireLineStateZeroed(sibling, f.mux, "the peer-closed sibling retained Mux state");
    twfRequire(! lineIsAlive(related), "the related child did not complete its own Finish");
    twfRequire(lineIsAlive(f.parent_l) && muxChildCount(parent) == 0,
               "the returned peer Close affected the parent or retained a child");
#ifdef MUX_OUTPUT_CLIENT
    twfRequireEqualU32(f.trace.prev_finish, 1, "the returned peer Close lost or duplicated sibling Finish");
#else
    twfRequireEqualU32(f.trace.next_finish, 1, "the returned peer Close lost or duplicated sibling Finish");
#endif
    frame_view_t frames[2];
    twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, ARRAY_SIZE(frames)) == 2 &&
                   frames[0].flags == kMuxFlagClose && frames[0].cid == kTestChildCid &&
                   frames[1].flags == kMuxFlagClose && frames[1].cid == 101,
               "the returned peer Close echoed a frame or reordered local Closes");
    lineUnref(related);
    lineUnref(sibling);
    lineUnref(f.child_l);
    f.child_l = NULL;
    fixtureTeardown(&f);
}

#ifndef MUX_OUTPUT_CLIENT
static input_result_t pqFirstFrameCapture(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(t, l, sbufEnsureOrdinary(lineGetBufferPool(l), buf));
    return kInputReady;
}

static void pqFirstFrameInput(pq_fixture_t *f, const uint8_t *bytes, uint32_t length, bool splice_input)
{
#if WW_HAVE_SPLICE
    if (splice_input)
    {
        pqReceive(f->mux, f->parent_l, pqSpliceBytes(f, bytes, length));
        return;
    }
#else
    discard splice_input;
#endif
    pqReceiveBytes(f, bytes, length);
}

/* Empty DATA does not consume the exception. Pause may end before or after the
 * first frame completes, but only later frames may deliver partial bodies. */
static void caseFirstDataFrame(bool splice_input, unsigned pause_mode)
{
    twfSetCase("server delivers the first nonempty DATA frame whole and later frames incrementally");
    pq_fixture_t f;
    pqSetup(&f);
    pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
    f.next->fnPayloadU = pqFirstFrameCapture;
    pq_state_t *child  = lineGetState(f.child_l, f.mux);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    if (pause_mode)
        frameBlock(&f, f.child_l);

    uint8_t empty[kMuxFrameLength];
    writeFrameHeader(empty, 0, kMuxFlagData, kTestChildCid);
    pqFirstFrameInput(&f, empty, sizeof(empty), splice_input);
    twfRequire(pqChildDeliveries(&f) == 0 && frameQueued(child->l) == 0,
               "empty first DATA produced a callback or queue entry");

    uint8_t wire[kMuxFrameLength + 32];
    writeFrameHeader(wire, 32, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < 32; ++i)
        wire[kMuxFrameLength + i] = patternByte(i);
    for (uint32_t offset = 0; offset < sizeof(wire);)
    {
        const uint32_t count = min(3U, (uint32_t) sizeof(wire) - offset);
        pqFirstFrameInput(&f, wire + offset, count, splice_input);
        offset += count;
        if (pause_mode == 1 && offset == 12)
        {
            frameUnblock(&f, f.child_l);
            muxTestSettle();
        }
        if (offset < sizeof(wire))
            twfRequire(pqChildDeliveries(&f) == 0 && frameQueued(child->l) == 0,
                       "first DATA frame escaped before its final byte");
    }
    if (pause_mode == 2)
    {
        twfRequire(pqChildDeliveries(&f) == 0 && frameQueued(child->l) == 1 && frameCost(child->l).bytes == 32,
                   "paused first DATA frame was delivered or split into queue entries");
        frameUnblock(&f, f.child_l);
        muxTestSettle();
    }
    twfRequire(pqChildDeliveries(&f) == 1 && f.trace.capture_len == 32 &&
                   memcmp(f.capture, wire + kMuxFrameLength, 32) == 0,
               "first DATA frame was not delivered once with its complete body");
    twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0 && frameCost(child->l).charge == 0 &&
                   muxChildQueueUsage(parent->parent_state).charge == 0,
               "first DATA frame retained parser or child queue ownership after delivery");

    uint8_t later[kMuxFrameLength + 2];
    writeFrameHeader(later, 2, kMuxFlagData, kTestChildCid);
    later[kMuxFrameLength]     = 0x61;
    later[kMuxFrameLength + 1] = 0x62;
    pqFirstFrameInput(&f, later, sizeof(later) - 1, splice_input);
    twfRequire(pqChildDeliveries(&f) == 2 && f.trace.capture_len == 33 && f.capture[32] == 0x61,
               "later DATA frame waited for its complete body");
    pqFirstFrameInput(&f, later + sizeof(later) - 1, 1, splice_input);
    twfRequire(pqChildDeliveries(&f) == 3 && f.trace.capture_len == 34 && f.capture[33] == 0x62 &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "later DATA frame lost its suffix or retained parser state");
    fixtureTeardown(&f);
}
#endif

static void caseFrameLengthFragmentation(uint32_t length, uint32_t first, bool byte_tail)
{
    twfSetCase("24-bit frame delivers its available body immediately on low-profile pools");
    g_pool_size = LARGE_BUFFER_SIZE_RAM_LOW;
    pq_fixture_t f;
    fixtureSetup(&f, length + 1U);
    pqStartStreamingChild(&f);
    const uint32_t wire_length = kMuxFrameLength + length;
    uint8_t       *wire        = memoryAllocate(wire_length);
    writeFrameHeader(wire, length, kMuxFlagData, kTestChildCid);
    for (uint32_t i = 0; i < length; ++i)
        wire[kMuxFrameLength + i] = patternByte(i);
    pqReceiveBytes(&f, wire, first);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    twfRequire(lineIsAlive(f.parent_l) && parent->parent_state != NULL &&
                   f.trace.capture_len == (first > kMuxFrameLength ? first - kMuxFrameLength : 0),
               "valid incomplete frame closed or retained available bytes");
    for (uint32_t offset = first; offset < wire_length;)
    {
        const uint32_t count = byte_tail ? 1U : wire_length - offset;
        pqReceiveBytes(&f, wire + offset, count);
        offset += count;
        if (offset < wire_length)
            twfRequire(parent->parent_state != NULL && f.trace.capture_len == offset - kMuxFrameLength &&
                           tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
                       "available DATA bytes waited for frame completion");
    }
    twfRequire((length != 0 || pqChildDeliveries(&f) == 0) && f.trace.capture_len == length &&
                   tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "completed boundary frame lost bytes or generated an empty callback");
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(f.capture[i] == patternByte(i), "fragmented maximum body changed bytes");
    memoryFree(wire);
    fixtureTeardown(&f);
    g_pool_size = kTestLargeBufferSize;
}

static void caseInvalidFrameLength(uint32_t length, uint8_t flag, bool unknown_cid, bool suffix)
{
    twfSetCase("oversized declaration closes only its parent at header completion and discards suffix");
    pq_fixture_t f;
    fixtureSetup(&f, 64);
    pq_tstate_t *ts = tunnelGetState(f.mux);
    discard      ts;
    /* A second independent parent must remain usable after malformed input. */
    line_t     *other_parent = frameParent(&f);
    pq_state_t *other        = lineGetState(other_parent, f.mux);
    line_t     *other_child  = pqSibling(&f, other, 99);
    uint8_t wire[2 * kMuxFrameLength + 1];
    writeFrameHeader(wire, length, flag, unknown_cid ? UINT32_MAX : kTestChildCid);
    writeFrameHeader(wire + kMuxFrameLength, 1, kMuxFlagData, kTestChildCid);
    wire[2 * kMuxFrameLength] = 0x5a;
    lineRef(f.parent_l);
    lineRef(f.child_l);
    pqReceiveBytes(&f, wire, 7);
    twfRequire(((pq_state_t *) lineGetState(f.parent_l, f.mux))->parent_state != NULL,
               "partial malformed header closed before length could be decoded");
#if WW_HAVE_SPLICE
    if (suffix)
        pqReceive(f.mux, f.parent_l, pqSpliceBytes(&f, wire + 7, sizeof(wire) - 7U));
    else
#endif
        pqReceiveBytes(&f, wire + 7, suffix ? sizeof(wire) - 7U : 1U);
    twfRequire(pqChildDeliveries(&f) == 0, "invalid frame or suffix reached a child");
    twfRequireLineStateZeroed(f.parent_l, f.mux, "invalid length retained parent state");

#ifdef MUX_OUTPUT_CLIENT
    twfRequire(! lineIsAlive(f.parent_l) && f.parent_l->aborting && ! f.trace.next_finish,
               "invalid length did not abort owned parent");
    lineUnref(f.parent_l);
    f.parent_l = NULL;
    lineUnref(f.child_l);
#else
    twfRequire(f.parent_l->aborting && ! f.trace.prev_finish && ! lineIsAlive(f.child_l),
               "invalid length did not abort borrowed parent");
    lineUnref(f.parent_l);
    lineUnref(f.child_l);
    f.child_l = NULL;
#endif
    line_t *saved_parent = f.parent_l;
    f.parent_l           = other_parent;
    writeFrameHeader(wire, 1, kMuxFlagData, 99);
    wire[kMuxFrameLength] = 0x36;
    pqReceiveBytes(&f, wire, kMuxFrameLength + 1);
    twfRequire(pqChildDeliveries(&f) == 1 && f.capture[0] == 0x36, "malformed peer damaged independent parent");
    pqDestroySibling(&f, other_child);
    closeFrameEndpoint(pqParentSink(&f), other_parent);
    f.parent_l = saved_parent;
    fixtureTeardown(&f);
}

static void runFrameLengthCases(void)
{
    const uint32_t lengths[] = {0, 1, 65527, 65535, 65536, kMuxMaxDataFrameLength - 1, kMuxMaxDataFrameLength};
    for (size_t i = 0; i < ARRAY_SIZE(lengths); ++i)
        for (uint32_t split = 1; split < kMuxFrameLength; ++split)
            caseFrameLengthFragmentation(lengths[i], split, false);
    caseFrameLengthFragmentation(kMuxMaxDataFrameLength, 65535, false);
    caseFrameLengthFragmentation(kMuxMaxDataFrameLength, 65536, false);
    caseFrameLengthFragmentation(kMuxMaxDataFrameLength, kMuxMaxBufferedFrameLength - 1U, false);
    caseFrameLengthFragmentation(kMuxMaxDataFrameLength, kMuxMaxDataFrameLength, true);
    const uint8_t flags[] = {kMuxFlagOpen, kMuxFlagClose, kMuxFlagFlowPause, kMuxFlagFlowResume, kMuxFlagData, 255};
    for (size_t i = 0; i < ARRAY_SIZE(flags); ++i)
        for (unsigned cid = 0; cid < 2; ++cid)
            for (unsigned suffix = 0; suffix < 2; ++suffix)
            {
                caseInvalidFrameLength(kMuxMaxDataFrameLength + 1U, flags[i], cid != 0, suffix != 0);
                caseInvalidFrameLength(0xffffff, flags[i], cid != 0, suffix != 0);
            }
}

#include "mux_delivery_cases.h"
#include "mux_receive_limits_cases.h"
#include "mux_writer_cases.h"

static bool pqStreamCloseParent;
static bool pqStreamQueuedResume;

static input_result_t pqStreamCallback(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
#ifdef MUX_OUTPUT_CLIENT
    twfRecordPrevPayload(t, l, buf);
#else
    twfRecordNextPayload(t, l, buf);
#endif
    if (pqChildDeliveries(pqFixture) == 1)
    {
        if (pqStreamCloseParent)
            pqRequestParentLoss(pqFixture);
        else
        {
            uint8_t        suffix[2 + kMuxFrameLength + 1] = {0x22, 0x33};
            const uint32_t tail                            = pqStreamQueuedResume ? 1 : 2;
            if (pqStreamQueuedResume)
                suffix[0] = 0x33;
            writeFrameHeader(suffix + tail, 1, kMuxFlagData, kTestChildCid);
            suffix[tail + kMuxFrameLength] = 0x44;
            pqReceiveBytes(pqFixture, suffix, tail + kMuxFrameLength + 1);
        }
    }
    return kInputReady;
}

static void caseStreamingCallbackLifetime(bool close_parent, bool queued_resume)
{
    twfSetCase(close_parent ? "parent closure during a DATA prefix preserves only the delivered bytes"
                            : "reentrant DATA suffix observes published parser progress and preserves stream order");
    pq_fixture_t f;
    pqSetup(&f);
    pqStartStreamingChild(&f);
    pqStreamCloseParent                                     = close_parent;
    pqStreamQueuedResume                                    = queued_resume;
    if (queued_resume)
        pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
#ifdef MUX_OUTPUT_CLIENT
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    f.prev->fnPayloadD                                                    = pqStreamCallback;
#else
    f.next->fnPayloadU = pqStreamCallback;
#endif
    lineRef(f.parent_l);
    lineRef(f.child_l);
    uint8_t prefix[kMuxFrameLength + 1];
    writeFrameHeader(prefix, 3, kMuxFlagData, kTestChildCid);
    prefix[kMuxFrameLength] = 0x11;
    wloopEnterOperation();
    pqReceiveBytes(&f, prefix, sizeof(prefix));
    if (queued_resume)
        frameBlock(&f, f.child_l);
    wloopLeaveOperation(f.env.loop);
    if (queued_resume)
    {
        const uint8_t older = 0x22;
        pqReceiveBytes(&f, &older, 1);
        twfRequire(pqChildDeliveries(&f) == 0, "queued streaming input crossed a receiver gate");
        frameUnblock(&f, f.child_l);
    }
    muxTestSettle();
    if (close_parent)
    {
        twfRequire(f.trace.capture_len == 1 && f.capture[0] == 0x11,
                   "parent loss retracted an already delivered prefix or delivered the missing suffix");
        twfRequireLineStateZeroed(f.parent_l, f.mux, "parent close retained parser state");
        twfRequire(! lineIsAlive(f.child_l) && f.child_l->aborting && ! f.trace.next_finish && ! f.trace.prev_finish,
                   "an incomplete body ended successfully after parent loss");
    }
    else
    {
        const uint8_t expected[] = {0x11, 0x22, 0x33, 0x44};
        twfRequire(f.trace.capture_len == sizeof(expected) && memcmp(f.capture, expected, sizeof(expected)) == 0,
                   "nested suffix or next frame changed child stream order");
        pq_state_t *parent = lineGetState(f.parent_l, f.mux);
        twfRequire(tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
                   "nested carrier input remained stranded after callback return");
    }
    pqReleaseClosedFixtureRefs(&f);
    fixtureTeardown(&f);
}

static uint32_t pqNestedCaptured;
static size_t   pqNestedKept;

/* Enqueue the last byte and the next frame's prefix between a local
 * Pause and Resume while still inside the first payload callback. */
static input_result_t pqNestedResumeCallback(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
#ifdef MUX_OUTPUT_CLIENT
    twfRecordPrevPayload(t, l, buf);
#else
    twfRecordNextPayload(t, l, buf);
#endif
    if (pqChildDeliveries(pqFixture) != 1)
        return kInputReady;
    tunnelHoldPressure(pqSource(pqFixture), l, kReceiveUp);

    uint8_t suffix[1 + kMuxFrameLength + 1] = {0x22};
    writeFrameHeader(suffix + 1, 3, kMuxFlagData, kTestChildCid);
    suffix[1 + kMuxFrameLength] = 0x33;
    pqReceiveBytes(pqFixture, suffix, sizeof(suffix));
#ifdef MUX_OUTPUT_CLIENT
    tunnelReleaseInput(pqFixture->prev, l, false);
#else
    tunnelReleaseInput(pqFixture->next, l, true);
#endif
    pq_state_t *parent = lineGetState(pqFixture->parent_l, pqFixture->mux);
    pqNestedCaptured   = pqFixture->trace.capture_len;
    pqNestedKept       = tunnelInputBytes(parent->t, parent->l, kReceiveUp);
    return kInputReady;
}

/* The carrier must retain the partial body behind earlier child bytes.
 * The final Resume alone makes progress, without another carrier read. */
static void caseNestedResumeKeptFrame(void)
{
    twfSetCase("nested Resume leaves a kept DATA body to the active receive loop in stream order");
    pq_fixture_t f;
    pqSetup(&f);
    pqStartStreamingChild(&f);
    pqParentSink(&f)->pqPayloadSlot = pqDiscardSink;
#ifdef MUX_OUTPUT_CLIENT
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    f.prev->fnPayloadD                                                    = pqNestedResumeCallback;
#else
    f.next->fnPayloadU = pqNestedResumeCallback;
#endif
    pqNestedCaptured = 0;
    pqNestedKept     = 0;
    uint8_t prefix[kMuxFrameLength + 1];
    writeFrameHeader(prefix, 2, kMuxFlagData, kTestChildCid);
    prefix[kMuxFrameLength] = 0x11;
    pqReceiveBytes(&f, prefix, sizeof(prefix));
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    twfRequire(pqNestedCaptured == 1 && pqNestedKept == 0,
               "carrier input or Resume reentered the first service delivery");
    muxTestSettle();
    twfRequire(f.trace.capture_len == 3 && tunnelInputBytes(parent->t, parent->l, kReceiveUp) == 0,
               "queued Resume did not deliver the kept body after the callback");
    const uint8_t rest[] = {0x44, 0x55};
    pqReceiveBytes(&f, rest, sizeof(rest));
    const uint8_t expected[] = {0x11, 0x22, 0x33, 0x44, 0x55};
    twfRequire(f.trace.capture_len == sizeof(expected) && memcmp(f.capture, expected, sizeof(expected)) == 0,
               "nested Resume changed child stream order");
    fixtureTeardown(&f);
}

static unsigned pqReceivedBytes;

static input_result_t pqReceiveOne(tunnel_t *t, line_t *child, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(child == pqFixture->child_l && sbufGetLength(buf) == 1 &&
                   *sbufGetRawPtr(buf) == patternByte(pqReceivedBytes),
               "coalesced DATA changed order or CID");
    ++pqReceivedBytes;
    lineReuseBuffer(child, buf);
    return kInputReady;
}

static bool                   pqStopSecond;
static unsigned               pqTurns;

/* This receiver's decision follows Mux's backlog observation after
 * record one. The new Pause races the carrier handoff of FlowResume. */
static void pqPauseDuringFlowResume(tunnel_t *receiver, line_t *line)
{
    twfRequire(tunnelNotified(receiver, line, kReceiveUp, kNotifyTurn), "receiver did not get its turn");
    pq_fixture_t *f     = pqFixture;
    pq_state_t   *child = lineGetState(f->child_l, f->mux);
    twfRequire(! child->flow_paused_sent && pqReceivedBytes == 1 && frameCost(f->child_l).bytes == 1,
               "the wire decision did not run with one runnable byte left");
    tunnelRequireControlInput(f->hops[0], f->child_l, kReceiveUp, false);
    if (pqStopSecond)
        frameBlock(f, f->child_l);
    else
        tunnelHoldPressure(pqSource(f), f->child_l, kReceiveUp);
}

static input_result_t pqFirstDuringResume(tunnel_t *receiver, line_t *line, input_t *input)
{
    discard pqReceiveOne(receiver, line, input);
    if (pqReceivedBytes == 1)
    {
        receiver->onProtocolProgress = pqPauseDuringFlowResume;
        twfRequire(tunnelRequestTurn(receiver, line, kReceiveUp, false), "receiver could not queue the second Pause");
    }
    return kInputReady;
}

/* The carrier has no earlier work. Its first Est runs inline, then
 * self-dispatch consumes all but one queued turn before releasing the
 * child. The child's own parked input cannot affect this count. */
static void pqReleaseAtBoundary(tunnel_t *receiver, line_t *line)
{
    if (++pqTurns < kTunnelDispatchQuantum)
        tunnelDownstreamEst(receiver, line);
    else
        frameUnblock(pqFixture, pqFixture->child_l);
}

static void caseFlowResumeAcrossYield(bool block)
{
    twfSetCase("a new destination Pause during FlowResume is independent of the receiver gate");
    pq_fixture_t f;
    pqSetupThreshold(&f);
    pq_state_t  *child                       = lineGetState(f.child_l, f.mux);
    pq_state_t  *parent                      = child->parent;
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.child_buffer_resume_threshold = 2;
    pqReceivedBytes = pqTurns   = 0;
    pqStopSecond                = block;
    child->open_frame_submitted = true;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqFirstDuringResume;
#else
    f.next->fnPayloadU = pqFirstDuringResume;
#endif
    frameBlock(&f, f.child_l);
    uint8_t  input[2 * (kMuxFrameLength + 1)];
    uint32_t offset = appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, patternByte(0));
    appendInputFrame(input, offset, kTestChildCid, kMuxFlagData, 1, patternByte(1));
    pqReceiveBytes(&f, input, sizeof(input));
    muxTestSettle();
    twfRequire(child->flow_paused_sent && frameQueued(f.child_l) == 2 &&
                   frameCost(f.child_l).charge == splitCost(f.env.pool, 1) + decodedCost(f.env.pool, 1),
               "Q=T at a gate did not trigger a backlog Pause");
    pqParentSink(&f)->fnEstD = pqReleaseAtBoundary;
    tunnelDownstreamEst(pqParentSink(&f), f.parent_l);
    twfRequire(pqReceivedBytes == 1 && frameQueued(f.child_l) == 1 && pqTurns == kTunnelDispatchQuantum,
               "the first record did not hit the dispatch yield");
    muxTestSettle();
    twfRequire(tunnelConsumerPaused(f.mux, child->l, kReceiveUp) && child->flow_paused_sent &&
                   pqReceivedBytes == (block ? 1U : 2U) && frameCost(f.child_l).bytes == (size_t) block &&
                   linePayloadParked(f.child_l, kReceiveUp) == block,
               "Pause changed local eligibility or Block lost a parked byte");
    if (block)
        frameUnblock(&f, f.child_l);
    else
        tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
    muxTestSettle();
    frame_view_t controls[4];
    twfRequire(pqReceivedBytes == 2 && ! child->flow_paused_sent && ! muxChildQueueUsage(parent->parent_state).charge &&
                   parseFrames(f.capture, f.trace.capture_len, controls, 4) == 4 &&
                   controls[0].flags == kMuxFlagFlowPause && controls[1].flags == kMuxFlagFlowResume &&
                   controls[2].flags == kMuxFlagFlowPause && controls[3].flags == kMuxFlagFlowResume,
               "a crossing Pause lost pressure or wire order");
    fixtureTeardown(&f);
}

static unsigned pqSlowWrites, pqFastWrites;
#ifdef MUX_FRAME_TCP_ADAPTER
#include "mux_tcp_drain.h"
#else
static sbuf_t *pqPartial;
#endif

static void pqCheckFullFrame(sbuf_t *buf)
{
    ++pqSlowWrites;
    twfRequire(sbufGetLength(buf) == kMuxMaxDataFrameLength && *sbufGetRawPtr(buf) == pqSlowWrites &&
                   sbufGetRawPtr(buf)[kMuxMaxDataFrameLength - 1] == pqSlowWrites,
               "slow child crossed a queued Pause or lost stream order");
}

static input_result_t pqFullFrameSink(tunnel_t *t, line_t *child, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    pqCheckFullFrame(buf);
    lineReuseBuffer(child, buf);
    return kInputReady;
}

/* Use a partial sixth write to force a second gate under the first
 * Pause. Builds without TCP support model only the receiver gate. */
static input_result_t pqSlowAndFastSink(tunnel_t *t, line_t *child, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    discard t;
    if (child != pqFixture->child_l)
    {
        ++pqFastWrites;
        twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == pqFastWrites, "sibling DATA lost or reordered");
        lineReuseBuffer(child, buf);
        return kInputReady;
    }

#ifdef MUX_FRAME_TCP_ADAPTER
    buf = sbufEnsureOrdinary(lineGetBufferPool(child), buf);
    if (! pqTcp.primed)
    {
        pqTcp.primed = true;
        twfRequire(sbufGetLength(buf) == 1 && ! *sbufGetRawPtr(buf), "missing initial stalled byte");
        tcpAdapterWrite(lineGetState(child, t), buf);
        return kInputReady;
    }
    twfRequire(wioCheckWriteComplete(pqTcp.io), "a record entered while WIO held an earlier suffix");
    if (lineTunnelIsAttached(child, pqFixture->mux))
        twfRequire(tunnelConsumerPaused(pqFixture->mux, child, kReceiveUp),
                   "TCP released the producer before replaying its parked input");
#else
    twfRequire(! pqPartial, "a record entered before the earlier suffix drained");
#endif
    pqCheckFullFrame(buf);
#ifdef MUX_FRAME_TCP_ADAPTER
    if (pqSlowWrites == 6)
        pqTcp.held_charge = sbufGetQueueCharge(buf);
    tcpAdapterWrite(lineGetState(child, t), buf);
#else
    if (pqSlowWrites == 6)
    {
        sbufShiftRight(buf, kMuxMaxDataFrameLength / 2);
        pqPartial = buf;
        frameBlock(pqFixture, child); // The original Pause is still outstanding.
        return kInputReady;
    }
    lineReuseBuffer(child, buf);
#endif
    return kInputReady;
}

static void caseSlowChildWithHealthySibling(bool peer_close)
{
    twfSetCase("64 MiB retained by one child resumes around partial write and independent sibling traffic");
    pq_fixture_t   f;
    const uint32_t previous_pool_size = g_pool_size;
    g_pool_size                       = 128U * 1024U;
#ifdef MUX_FRAME_TCP_ADAPTER
    frameTcpEndpoint = frameSerialPath = true;
#endif
    pqSetup(&f);
#ifdef MUX_FRAME_TCP_ADAPTER
    frameTcpEndpoint = frameSerialPath = false;
#endif
    g_pool_size         = previous_pool_size;
    pq_state_t *child   = lineGetState(f.child_l, f.mux);
    pq_state_t *parent  = child->parent;
    line_t     *sibling = frameChild(&f, f.parent_l, 101, false);
#ifdef MUX_OUTPUT_CLIENT
    child->open_frame_submitted                                         = true;
    ((pq_state_t *) lineGetState(sibling, f.mux))->open_frame_submitted = true;
    f.prev->fnPayloadD                                                  = pqSlowAndFastSink;
#else
    f.next->fnPayloadU = pqSlowAndFastSink;
#endif
    pqSlowWrites = pqFastWrites = 0;
#ifdef MUX_FRAME_TCP_ADAPTER
    pqStartTcpStall(&f);
#else
    pqPartial                   = NULL;
    frameBlock(&f, f.child_l);
#endif
    for (unsigned i = 1; i <= 64; ++i)
    {
        sbuf_t *entry = bufferpoolGetBestFit(f.env.pool, kMuxFrameLength + kMuxMaxDataFrameLength, 32);
        sbufSetLength(entry, kMuxFrameLength + kMuxMaxDataFrameLength);
        writeFrameHeader(sbufGetMutablePtr(entry), kMuxMaxDataFrameLength, kMuxFlagData, kTestChildCid);
        memset(sbufGetMutablePtr(entry) + kMuxFrameLength, (int) i, kMuxMaxDataFrameLength);
        pqReceive(f.mux, f.parent_l, entry);
    }
    uint8_t fresh[kMuxFrameLength + 1];
    appendInputFrame(fresh, 0, 101, kMuxFlagData, 1, 1);
    pqReceiveBytes(&f, fresh, sizeof(fresh));
    muxTestSettle();
    twfRequire(pqFastWrites == 1 && ! pqSlowWrites && child->flow_paused_sent &&
                   frameCost(child->l).bytes == 64U * kMuxMaxDataFrameLength,
               "initial stall lost DATA, failed to pause or blocked the sibling");

#ifdef MUX_FRAME_TCP_ADAPTER
    pqDrainTcp(&f, false);
#else
    frameUnblock(&f, f.child_l);
#endif
    twfRequire(pqSlowWrites == 2 && frameQueued(f.child_l) == 62 && tunnelConsumerPaused(f.mux, child->l, kReceiveUp),
               "first Unblock did not yield under the original Pause");
    muxTestSettle();
#ifdef MUX_FRAME_TCP_ADAPTER
    twfRequire(wioGetWriteBufSize(pqTcp.io) == kMuxMaxDataFrameLength / 2 &&
                   wioGetWriteCharge(pqTcp.io) == pqTcp.held_charge &&
                   tunnelConsumerPaused(f.hops[0], f.child_l, kReceiveUp),
               "the sixth write lost its WIO suffix, allocation charge or original Pause");
#else
    twfRequire(pqPartial && sbufGetLength(pqPartial) == kMuxMaxDataFrameLength / 2, "missing simulated write suffix");
#endif
    twfRequire(pqSlowWrites == 6 && tunnelConsumerPaused(f.mux, child->l, kReceiveUp) && child->flow_paused_sent &&
                   frameCost(child->l).bytes == 58U * kMuxMaxDataFrameLength &&
                   muxChildQueueUsage(parent->parent_state).charge == frameCost(child->l).charge,
               "sixth write failed to preserve the socket suffix and the remaining Mux queue");
    appendInputFrame(fresh, 0, 101, kMuxFlagData, 1, 2);
    pqReceiveBytes(&f, fresh, sizeof(fresh));
    muxTestSettle();
    twfRequire(pqFastWrites == 2 && pqSlowWrites == 6 && lineCanStartWork(sibling, f.mux),
               "partial write stalled a healthy sibling");
    if (peer_close)
    {
        uint8_t close[kMuxFrameLength];
        writeFrameHeader(close, 0, kMuxFlagClose, kTestChildCid);
        pqReceiveBytes(&f, close, sizeof(close));
        muxTestSettle();
        twfRequire(! lineTunnelIsAttached(f.child_l, f.mux) && lineHasCloseDeadline(f.child_l) &&
                       frameQueued(f.child_l) == 58 && ! tunnelCanSend(pqSource(&f), f.child_l, ! kReceiveUp),
                   "peer Close failed to seal the stalled service edge");
    }
#ifdef MUX_FRAME_TCP_ADAPTER
    pqDrainTcp(&f, true);
#else
    lineReuseBuffer(f.child_l, pqPartial);
    pqPartial = NULL;
    frameUnblock(&f, f.child_l);
#endif
    twfRequire(pqSlowWrites == 8 && frameQueued(f.child_l) == 56,
               "second Unblock failed to resume at record seven and yield");
    muxTestSettle();
    twfRequire(pqSlowWrites == 64 && ! muxChildQueueUsage(parent->parent_state).charge &&
                   f.trace.next_finish + f.trace.prev_finish == (uint32_t) peer_close,
               "the local suffix waited for Resume, resumed too early or lost Finish");
    frame_view_t controls[2];
    twfRequire(parseFrames(f.capture, f.trace.capture_len, controls, 2) == (peer_close ? 1U : 2U) &&
                   controls[0].flags == kMuxFlagFlowPause && controls[0].cid == kTestChildCid &&
                   (peer_close || (controls[1].flags == kMuxFlagFlowResume && controls[1].cid == kTestChildCid)),
               "slow stream failed to finish in order with one matching peer Resume");
#ifdef MUX_FRAME_TCP_ADAPTER
    pqEndTcpDrain(&f, peer_close);
#endif
    fixtureTeardown(&f);
}

static void caseFullFramesAtChildLimit(void)
{
    twfSetCase("a carrier read can exceed one child's dispatch allowance");
    pq_fixture_t   f;
    const uint32_t previous_pool_size = g_pool_size;
    g_pool_size                       = 128U * 1024U;
    pqSetup(&f);
    g_pool_size       = previous_pool_size;
    pq_state_t *child = lineGetState(f.child_l, f.mux);
#ifdef MUX_OUTPUT_CLIENT
    child->open_frame_submitted = true;
    f.prev->fnPayloadD          = pqFullFrameSink;
#else
    f.next->fnPayloadU = pqFullFrameSink;
#endif
    pqSlowWrites = 0;
    sbuf_t *buf  = bufferpoolGetBestFit(f.env.pool, 4 * kMuxMaxBufferedFrameLength, 32);
    sbufSetLength(buf, 4 * kMuxMaxBufferedFrameLength);
    for (unsigned i = 0; i < 4; ++i)
    {
        uint8_t *frame = sbufGetMutablePtr(buf) + i * kMuxMaxBufferedFrameLength;
        writeFrameHeader(frame, kMuxMaxDataFrameLength, kMuxFlagData, kTestChildCid);
        memset(frame + kMuxFrameLength, (int) i + 1, kMuxMaxDataFrameLength);
    }
    pqReceive(f.mux, f.parent_l, buf);
    twfRequire(lineCanStartWork(f.child_l, f.mux) && pqSlowWrites == 2 &&
                   frameCost(child->l).bytes == 2 * kMuxMaxDataFrameLength,
               "two fitting frames should leave the remaining frames in Mux");
    muxTestSettle();
    twfRequire(pqSlowWrites == 4 && ! child->flow_paused_sent && ! frameCost(child->l).charge,
               "the unsent suffix stalled or lost wire order");
    fixtureTeardown(&f);
}

static void caseParkedChild(bool parent_loss)
{
    twfSetCase("a parked child handoff sleeps until delivery, even after the carrier detaches");
    pq_fixture_t f;
    pqSetup(&f);
    pqReceivedBytes   = 0;
#ifdef MUX_OUTPUT_CLIENT
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    f.prev->fnPayloadD          = pqReceiveOne;
    tunnelHoldDownstreamInput(f.prev, f.child_l);
#else
    f.next->fnPayloadU = pqReceiveOne;
    tunnelHoldUpstreamInput(f.next, f.child_l);
#endif
    for (unsigned i = 0; i < 2; ++i)
    {
        uint8_t input[kMuxFrameLength + 1];
        appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, patternByte(i));
        pqReceiveBytes(&f, input, sizeof(input));
    }
    if (parent_loss)
        pqLoseFixtureParent(&f, f.parent_l);
    muxTestSettle();
    twfRequire(! pqReceivedBytes && ! tunnelDispatchHasRunnableEntries(f.child_l) && frameCost(f.child_l).bytes == 2 &&
                   frameQueued(f.child_l) == 2 && linePayloadParked(f.child_l, kReceiveUp),
               "Mux lost its suffix or polled a blocked sink");
#ifdef MUX_OUTPUT_CLIENT
    tunnelReleaseDownstreamInput(f.prev, f.child_l);
#else
    tunnelReleaseUpstreamInput(f.next, f.child_l);
#endif
    muxTestSettle();
    twfRequire(pqReceivedBytes == 2 && lineIsAlive(f.child_l) != parent_loss && lineIsAlive(f.parent_l) != parent_loss,
               "unblock failed to deliver the ordered suffix before child close");
    fixtureTeardown(&f);
}

static input_result_t pqReholdCarrier(tunnel_t *relay, line_t *carrier, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    if (kReceiveUp)
        tunnelPrevDownstreamPayload(relay, carrier, buf);
    else
        tunnelNextUpstreamPayload(relay, carrier, buf);
    tunnelHoldInput(relay, carrier, ! kReceiveUp);
    return kInputReady;
}

static void caseWriterRehold(void)
{
    twfSetCase("a relay re-hold stops the writer even after the carrier queue empties");
    pq_fixture_t f;
    pqSetup(&f);
    pqWatermarks(&f, 1, 0);
    f.relay->pqPayloadSlot = pqReholdCarrier;
    if (kReceiveUp)
        tunnelHoldDownstreamInput(f.relay, f.parent_l);
    else
        tunnelHoldUpstreamInput(f.relay, f.parent_l);
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    muxTestSettle();
    pqWaitForProduction(f.child_l, pqReady);
    twfRequire(! pqDeliveries && pqHeld(f.child_l) && ! pqRetries && muxOutputCount(pqOutput(&f)) == 1 &&
                   tunnelReceiverPayloadPending(f.mux, f.parent_l, ! kReceiveUp),
               "known receiver gate did not keep the new frame at the carrier Mux slot");
    for (unsigned pass = 0; pass < 2; ++pass)
    {
        // The relay holds again after forwarding the last frame.
        if (kReceiveUp)
            tunnelReleaseDownstreamInput(f.relay, f.parent_l);
        else
            tunnelReleaseUpstreamInput(f.relay, f.parent_l);
        muxTestSettle();
        twfRequire(pqDeliveries == 1 && pqHeld(f.child_l) == ! pass && pqRetries == pass &&
                       pqOutput(&f)->sources_throttled == ! pass && ! muxOutputCharge(pqOutput(&f)),
                   "the empty writer ignored a relay re-hold or missed its final wake");
    }
    fixtureTeardown(&f);
}

static void caseParkedCarrier(void)
{
    twfSetCase("the unsent ordinary DATA frame stays in Mux while a framed handoff is parked");
    pq_fixture_t f;
    fixtureSetup(&f, 2 * kMuxMaxDataFrameLength + 32);
    pqInstallHooks(&f);
    pqWatermarks(&f, 2, 1);
#ifdef MUX_OUTPUT_CLIENT
    tunnelHoldUpstreamInput(f.next, f.parent_l);
#else
    tunnelHoldDownstreamInput(f.prev, f.parent_l);
#endif
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 2 * kMuxMaxDataFrameLength));
    muxTestSettle();
    pqWaitForProduction(f.child_l, pqReady);
    twfRequire(! pqDeliveries && pqHeld(f.child_l) && ! pqRetries && pqOutput(&f)->sources_throttled &&
                   muxOutputCount(pqOutput(&f)) == 2 &&
                   muxOutputBytes(pqOutput(&f)) ==
                       2 * kMuxMaxBufferedFrameLength + (! kReceiveUp ? kMuxFrameLength : 0),
               "a blocked parent leaked frames, producer permission or Mux ownership");
#ifdef MUX_OUTPUT_CLIENT
    tunnelReleaseUpstreamInput(f.next, f.parent_l);
#else
    tunnelReleaseDownstreamInput(f.prev, f.parent_l);
#endif
    muxTestSettle();
    twfRequire(pqDeliveries == 2 && pqRetries == 1 && ! muxOutputCharge(pqOutput(&f)),
               "a carrier unblock failed to finish a two-frame write");
    frame_view_t   frames[3];
    const uint32_t count = parseFrames(f.capture, f.trace.capture_len, frames, 3);
#ifdef MUX_OUTPUT_CLIENT
    twfRequire(count == 3 && frames[0].flags == kMuxFlagOpen, "client opening changed");
    requireReassembledPattern(frames, count, 1, 2 * kMuxMaxDataFrameLength);
#else
    twfRequire(count == 2, "server sent an extra frame");
    requireReassembledPattern(frames, count, 2 * kMuxMaxDataFrameLength);
#endif
    fixtureTeardown(&f);
}

static void caseParserYieldBeforeFinish(void)
{
    twfSetCase("a parser yield holds a later read and Finish while carrier controls run in order");
    pq_fixture_t f;
    pqSetup(&f);
    pqReceivedBytes             = 0;
    pq_state_t *child           = lineGetState(f.child_l, f.mux);
    child->open_frame_submitted = true;
    if (kReceiveUp)
        f.next->fnPayloadU = pqReceiveOne;
    else
        f.prev->fnPayloadD = pqReceiveOne;

    uint8_t  batch[64 * (kMuxFrameLength + 1) + kMuxFrameLength];
    uint32_t off = 0;
    for (unsigned i = 0; i < 64; ++i)
        off = appendInputFrame(batch, off, kTestChildCid, kMuxFlagData, 1, patternByte(i));
    appendInputFrame(batch, off, kTestChildCid, kMuxFlagFlowPause, 0, 0);
    frameBlock(&f, f.child_l);
    pqReceiveBytes(&f, batch, sizeof(batch));
    twfRequire(tunnelInputHeld(f.mux, f.parent_l, kReceiveUp) && ! child->child_flow.peer_flow_paused &&
                   frameQueued(f.child_l) == 64,
               "a control bypassed the parser quantum");

    uint8_t tail[2 * kMuxFrameLength + 1];
    appendInputFrame(tail, 0, kTestChildCid, kMuxFlagFlowResume, 0, 0);
    appendInputFrame(tail, kMuxFrameLength, kTestChildCid, kMuxFlagData, 1, patternByte(64));
    pqReceiveBytes(&f, tail, sizeof(tail));
    pqLoseFixtureParent(&f, f.parent_l);
    twfRequire(linePayloadParked(f.parent_l, kReceiveUp) && lineIsAlive(f.parent_l) && frameQueued(f.child_l) == 64,
               "the later read or Finish bypassed the scheduled parser");
    muxTestSettle();
    twfRequire(! lineIsAlive(f.parent_l) && ! f.parent_l->aborting && lineIsAlive(f.child_l) &&
                   frameQueued(f.child_l) == 65 && ! pqReceivedBytes,
               "the parser waited for a paused child or lost input before Finish");
    frameUnblock(&f, f.child_l);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! f.child_l->aborting && pqReceivedBytes == 65 &&
                   f.trace.next_finish + f.trace.prev_finish == 1,
               "the last queued byte failed to precede child Finish");
    fixtureTeardown(&f);
}

static void caseCoalescedDataAcrossTurns(void)
{
    twfSetCase("a carrier read with many DATA frames remains ordered across worker turns");
    enum
    {
        kFrames = 4097,
        kBytes  = kFrames * (kMuxFrameLength + 1)
    };
    pq_fixture_t f;
    pqSetupThreshold(&f);
    pqReceivedBytes                         = 0;
    pq_state_t  *child                      = lineGetState(f.child_l, f.mux);
    pq_state_t  *parent                     = lineGetState(f.parent_l, f.mux);
    pq_tstate_t *settings                   = tunnelGetState(f.mux);
    settings->limits.child_buffer_resume_threshold = 128;
#ifdef MUX_OUTPUT_CLIENT
    child->open_frame_submitted = true;
    f.prev->fnPayloadD          = pqReceiveOne;
#else
    f.next->fnPayloadU = pqReceiveOne;
#endif
    sbuf_t *buf = sbufReserveSpace(bufferpoolGetLargeBuffer(f.env.pool), kBytes);
    sbufSetLength(buf, kBytes);
    for (unsigned i = 0; i < kFrames; ++i)
    {
        uint8_t *frame = sbufGetMutablePtr(buf) + i * (kMuxFrameLength + 1);
        writeFrameHeader(frame, 1, kMuxFlagData, kTestChildCid);
        frame[kMuxFrameLength] = patternByte(i);
    }
    frameBlock(&f, f.child_l);
    pqReceive(f.mux, f.parent_l, buf);
    twfRequire(frameQueued(f.child_l) == 64 && tunnelWakePending(&parent->parent_state->continuation) &&
                   parent->parent_state->assembly_charge && ! child->flow_paused_sent &&
                   tunnelInputHeld(f.mux, f.parent_l, kReceiveUp) &&
                   tunnelConsumerPaused(pqParentSink(&f), f.parent_l, kReceiveUp),
               "a single turn bypassed the parser quantum, lost assembly charge or signaled too early");
    muxTestSettle();
    twfRequire(lineCanStartWork(f.child_l, f.mux) && child->flow_paused_sent && frameQueued(f.child_l) == kFrames &&
                   ! pqReceivedBytes &&
                   muxChildQueueUsage(parent->parent_state).charge == frameCost(f.child_l).charge &&
                   ! parent->parent_state->assembly_charge && ! tunnelInputHeld(f.mux, f.parent_l, kReceiveUp) &&
                   ! tunnelConsumerPaused(pqParentSink(&f), f.parent_l, kReceiveUp),
               "carrier continuation lost a parked delivery or left an uncharged backlog");
    frameUnblock(&f, f.child_l);
    twfRequire(pqReceivedBytes == kTunnelDispatchQuantum && frameQueued(f.child_l) == kFrames - kTunnelDispatchQuantum,
               "WW did not yield with a charged suffix after the first replay quantum");
    muxTestSettle();
    frame_view_t controls[2];
    twfRequire(pqReceivedBytes == kFrames && ! child->flow_paused_sent &&
                   ! muxChildQueueUsage(parent->parent_state).charge &&
                   parseFrames(f.capture, f.trace.capture_len, controls, 2) == 2 &&
                   controls[0].flags == kMuxFlagFlowPause && controls[1].flags == kMuxFlagFlowResume &&
                   controls[0].cid == kTestChildCid && controls[1].cid == kTestChildCid,
               "deferred DATA stalled, retained charge or lost its paired controls");
    fixtureTeardown(&f);
}

#include "mux_multihop_cases.h"

static void runParentOutputCases(void)
{
    caseSerialReaderEOF(false);
    caseSerialReaderEOF(true);
    caseDetachedGrowth(false, false);
    caseDetachedGrowth(false, true);
    caseDetachedGrowth(true, false);
#ifdef MUX_OUTPUT_CLIENT
    caseBorrowedTransfer(false);
    caseBorrowedTransfer(true);
#endif
    for (unsigned flags = 0; flags < 8; ++flags)
        caseSerialThreshold((flags & 1) != 0, (flags & 2) != 0, (flags & 4) != 0);

    for (unsigned order = 0; order < 2; ++order)
    {
        caseSerialGates(order != 0, false, false);
        caseSerialGates(order != 0, true, false);
        caseSerialGates(order != 0, true, true);
    }
    runWriterCases();
    runDeliveryCases();
#ifndef MUX_OUTPUT_CLIENT
    for (unsigned pause_mode = 0; pause_mode < 3; ++pause_mode)
    {
        caseFirstDataFrame(false, pause_mode);
#if WW_HAVE_SPLICE
        caseFirstDataFrame(true, pause_mode);
#endif
    }
#endif
    caseParserYieldBeforeFinish();
    caseCoalescedDataAcrossTurns();
    caseFlowResumeAcrossYield(false);
    caseFlowResumeAcrossYield(true);
    caseSlowChildWithHealthySibling(false);
    caseSlowChildWithHealthySibling(true);
    caseFullFramesAtChildLimit();
    caseParkedChild(false);
    caseParkedChild(true);
    caseWriterRehold();
    caseParkedCarrier();
    caseChildPauseWithoutQueuedData();
#ifdef MUX_OUTPUT_CLIENT
    for (unsigned mode = 0; mode < 7; ++mode)
    {
        caseClientPauseBeforeOpen(0, mode);
#if WW_HAVE_SPLICE
        caseClientPauseBeforeOpen(1, mode);
        caseClientPauseBeforeOpen(2, mode);
#endif
    }
#endif
    caseBlockedWriterBelowHighWater();
    caseWriterDirectPause(false);
    caseWriterDirectPause(true);
    caseControlIsNotWriter();
    for (int delta = -1; delta <= 1; ++delta)
        caseWriterLowBoundary(delta);
    caseSparseWriters();
    caseWriterSiblingDeath(false);
#ifdef MUX_OUTPUT_CLIENT
    caseWriterSiblingDeath(true);
#endif
    caseWriterRefillAboveLowWater();
    caseHeldWriterDeath(false);
    caseHeldWriterDeath(true);
    caseParentEarlyRelease();
    caseParentResumeBoundary(0);
    caseParentResumeBoundary(2);
    caseParentResumeFIFO();
    caseParentFairness();
    caseParentThrottleClock();
    for (unsigned mode = 0; mode < 5; ++mode)
        caseParentResumeMutation(mode);
    caseStreamingCallbackLifetime(false, false);
    caseStreamingCallbackLifetime(false, true);
    caseStreamingCallbackLifetime(true, false);
    caseNestedResumeKeptFrame();
    runReceiveLimitCases();
    runFrameLengthCases();
#if WW_HAVE_SPLICE
    caseMaximumFittingSplice();
    for (unsigned mode = 0; mode < 6; ++mode)
        caseSpliceBatch(mode);
    for (unsigned mode = 0; mode < 3; ++mode)
        caseSpliceBatchAdmission(mode);
    runBoundedSpliceRetentionCases();
    for (unsigned detach = 0; detach < 3; ++detach)
        for (unsigned discard_queue = 0; discard_queue < 2; ++discard_queue)
            caseAccountedSpliceLifecycle(detach, discard_queue != 0);
    caseAccountedSpliceLimitRefusal();
    for (unsigned input = 0; input < 2; ++input)
        for (unsigned complete = 0; complete < 2; ++complete)
            for (unsigned paused = 0; paused < 2; ++paused)
                caseSpliceManyIncompleteFragments(input != 0, complete != 0, paused != 0);
    casePausedSplitFramesRetainWholeEntries(false);
    casePausedSplitFramesRetainWholeEntries(true);
    caseSpliceParentOutput(false);
    caseSpliceParentOutput(true);
    caseSpliceWaitingCancellation();
    caseSpliceIncompleteCarrier();
    for (unsigned paused = 0; paused < 2; ++paused)
        for (unsigned in_pipe = 0; in_pipe < 2; ++in_pipe)
        {
            caseSpliceDecodedFrames(paused != 0, in_pipe != 0, 0);
            caseSpliceDecodedFrames(paused != 0, in_pipe != 0, 32);
        }
#endif
    caseChildCloseKeepsParentParsing();
    caseQueueLimitCloseCannotReenterChild(false);
    caseQueueLimitCloseCannotReenterChild(true);
    caseParentQueuedChildClose(false);
    caseParentQueuedChildClose(true);
    caseChildCloseRefusalDefersSibling(false);
    caseChildCloseRefusalDefersSibling(true);
    caseChildCloseDefersReturnedInput(kSiblingCloseOnly);
    caseChildCloseDefersReturnedInput(kSiblingPausedDataAndClose);
    caseChildCloseDefersReturnedInput(kSiblingWritableDataAndClose);
    caseChildCloseDefersReturnedInput(kSiblingWritableDataOnly);
    caseChildCloseDefersReturnedInput(kSiblingWritablePartialData);
    caseDetachedLimitBeforeDeferredResume(false);
    caseDetachedLimitBeforeDeferredResume(true);
    for (unsigned i = 0; i < 4; ++i)
        caseOverlappingParentLossQuota((i & 1) != 0, (i & 2) != 0);
    caseCarrierExpansion(false);
    caseCarrierExpansion(true);
    caseParentAdmissionArithmetic();
    caseParentPumpReentrancy();
    caseKeepaliveParentPause();
    caseKeepaliveParentLoss();
    caseParentGate(false);
    caseParentGate(true);
    caseParentGateMutation();
    caseParentHardLimit(true, false);
    caseParentHardLimit(false, false);
    caseParentHardLimit(false, true);
    caseProfileConfiguration(false);
    caseProfileConfiguration(true);
    caseParentWriteConfiguration();
    caseParentResumeConfiguration();
}
