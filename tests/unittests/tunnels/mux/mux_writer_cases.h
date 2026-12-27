#pragma once

/*
 * MuxClient upstream and MuxServer downstream share the same admission
 * checks. Exercise them through WW with a real delivery grant, a paused
 * carrier and independent sibling writers. Queue costs include metadata
 * only on the WW side. Fixture ratios scale the byte limits to KiB.
 */
#include "MuxCommon/reactive/encode.h"
#include "mux_deadline_clock.h"

static void pqWriterLimits(pq_fixture_t *f, uint32_t limit, uint32_t pause, uint32_t resume)
{
    pq_tstate_t *ts                          = tunnelGetState(f->mux);
    ts->limits.parent_write_limit            = limit;
    ts->limits.parent_write_pause_threshold  = pause;
    ts->limits.parent_write_resume_threshold = resume;
}

static tunnel_payload_result_t pqWriteGranted(pq_fixture_t *f, line_t *line, sbuf_t *buf, pq_grant_t *grant,
                                              bool *admitted)
{
    tunnel_payload_delivery_t delivery = pqGrant(grant);
    return tunnelSubmitPayload(pqSource(f), line, ! kReceiveUp, buf, admitted, &delivery);
}

static void pqFillWriters(pq_fixture_t *f, size_t first, size_t second)
{
    pq_state_t *parent = lineGetState(f->parent_l, f->mux);
    pqParentPause(f);
    line_t *a = pqSibling(f, parent, 100);
    pqSend(f->mux, a, pqChargedBuffer(first));
    if (second)
    {
        line_t *b = pqSibling(f, parent, 101);
        pqSend(f->mux, b, pqChargedBuffer(second));
    }
    muxTestSettle();
    twfRequire(! pqDeliveries && bufferqueueGetCharge(&pqOutput(f)->pending) == first + second,
               "independent writers failed to seed exact storage charges");
}

static void caseWriterShortage(bool below_resume, bool established, bool close_source)
{
    twfSetCase("a blocked writer retries at exact fit even below the aggregate release threshold");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 8192, 7168, 4096);
    const size_t residual = below_resume ? 2048 : 5120;
    const size_t required = 8192 - residual;
    pqFillWriters(&f, 1024, residual);
    twfRequire(! pqPauses && ! pqResumes, "the paused carrier throttled writers whose batches fit below high water");
    pq_state_t *child           = lineGetState(f.child_l, f.mux);
    child->open_frame_submitted = established;
    bool       marker           = false;
    pq_grant_t grant            = {.result = kDeliveryAccept};
    sbuf_t    *buf              = pqChargedBuffer(required);
    twfRequire(pqWriteGranted(&f, f.child_l, buf, &grant, &marker) == kTunnelPayloadQueued && marker,
               "an inline shortage did not transfer to WW");
    muxTestSettle();
    twfRequire(! grant.commits && ! grant.settlements && ! pqDeliveries && child->writer && pqPauses == 1 &&
                   ! pqResumes && child->child_flow.capacity_paused && ! child->child_flow.parent_write_paused &&
                   child->open_frame_submitted == established && ! pqOutput(&f)->sources_throttled &&
                   bufferqueueGetCharge(&pqOutput(&f)->pending) == 1024 + residual &&
                   lineQueuedCost(f.child_l, ! kReceiveUp).charge == required + tunnelQueuedEventSize() &&
                   linePayloadParked(f.child_l, ! kReceiveUp) && ! tunnelDispatchHasRunnableEntries(f.child_l),
               "temporary shortage failed to park only the writer whose batch did not fit");
    twfRequire(wloopProcessEvents(f.env.loop, 0) == 0 && ! grant.commits, "a capacity wait polled instead of sleeping");
    if (close_source)
    {
        pqFinish(f.mux, f.child_l);
        twfRequire(f.child_l->close_deadline_ms && ! grant.commits && ! (lineCanStartWork(f.child_l, pqSource(&f))) &&
                       lineQueuedCost(f.child_l, ! kReceiveUp).charge == required + 2 * tunnelQueuedEventSize(),
                   "Finish bypassed the parked Payload or failed to start its deadline");
    }
    else
        pqPauseAt = 1;
    pqReleaseParent(&f);
    if (! close_source)
    {
        twfRequire(pqDeliveries == 1 && grant.commits == 1 && grant.settlements == 1 && grant.delivered && marker &&
                       ! child->writer && child->open_frame_submitted &&
                       bufferqueueGetCharge(&pqOutput(&f)->pending) == 8192 && pqOutput(&f)->sources_throttled &&
                       ! lineQueuedCost(f.child_l, ! kReceiveUp).charge,
                   "the first pop failed to admit exactly one whole writer turn");
        pqReleaseParent(&f);
    }
    frame_view_t   frames[5];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 5);
    const unsigned data  = established ? 2U : 3U;
    twfRequire(lineIsAlive(f.parent_l) && lineIsAlive(f.child_l) == ! close_source && grant.commits == 1 &&
                   grant.settlements == 1 && grant.delivered && marker && count == data + 1 + close_source &&
                   frames[0].cid == 100 && frames[1].cid == 101 &&
                   (established || (frames[2].flags == kMuxFlagOpen && frames[2].cid == kTestChildCid)) &&
                   frames[data].flags == kMuxFlagData && frames[data].cid == kTestChildCid &&
                   frames[data].length == 1 && frames[data].data[0] == 17 &&
                   (! close_source || frames[data + 1].flags == kMuxFlagClose) &&
                   ! bufferqueueGetCharge(&pqOutput(&f)->pending) && pqPauses == 1 && pqResumes == ! close_source,
               "the accepted writer, matched Resume or ordered Close was lost or duplicated");
    fixtureTeardown(&f);
}

static void caseDepartedReader(bool backlog)
{
    twfSetCase("a departing reader releases its wire hold while an older writer still needs the peer");
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *child           = lineGetState(f.child_l, f.mux);
    child->open_frame_submitted = true;
    frameBlock(&f, f.child_l);
    uint8_t input[2 * kMuxFrameLength + 2];
    if (backlog)
    {
        pq_tstate_t *ts                          = tunnelGetState(f.mux);
        ts->limits.child_buffer_resume_threshold = 1;
        appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 0x41);
        pqReceiveBytes(&f, input, kMuxFrameLength + 1);
    }
    else
        pqChildPause(f.mux, f.child_l);
    muxTestSettle();
    twfRequire(child->flow_paused_sent && frameQueued(f.child_l) == (size_t) backlog && pqDeliveries == 1,
               "the reader did not pause the peer");

    // The final byte is accepted before the source receives its Pause.
    pq_grant_t grant  = {.result = kDeliveryAccept};
    bool       marker = false;
    writeFrameHeader(input, 0, kMuxFlagFlowPause, kTestChildCid);
    wloopEnterOperation();
    pqReceiveBytes(&f, input, kMuxFrameLength);
    twfRequire(! pqPauses &&
                   pqWriteGranted(&f, f.child_l, pqChargedBuffer(512), &grant, &marker) == kTunnelPayloadQueued &&
                   marker,
               "the final writer did not enter WW before Pause");
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(pqPauses == 1 && linePayloadParked(f.child_l, ! kReceiveUp) && ! grant.commits,
               "the peer failed to hold the final writer");

    // A reply already in flight ends this read halfway through its body.
    mux_parent_state_t *state = child->parent->parent_state;
    appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 2, 0x42);
    pqReceiveBytes(&f, input, kMuxFrameLength + 1);
    muxTestSettle();
    twfRequire(state->reading_frame && splicestreamBodyBytes(state->read_stream) == 1,
               "a live blocked reader lost the reply prefix");

    pqFinish(f.mux, f.child_l);
    muxTestSettle();
    frame_view_t frames[4];
    twfRequire(lineIsAlive(f.child_l) && f.child_l->close_deadline_ms && ! grant.commits &&
                   parseFrames(f.capture, f.trace.capture_len, frames, 4) == 2 &&
                   frames[0].flags == kMuxFlagFlowPause && frames[1].flags == kMuxFlagFlowResume,
               "the retired reader left its peer paused behind the parked writer");
    twfRequire(state->reading_frame && ! splicestreamBodyBytes(state->read_stream) && ! frameQueued(f.child_l),
               "the retired reader retained obsolete reply bytes");

    // The peer can now finish its reply and release our writer.
    input[0] = 0x42;
    appendInputFrame(input, 1, kTestChildCid, kMuxFlagData, 1, 0x43);
    writeFrameHeader(input + kMuxFrameLength + 2, 0, kMuxFlagFlowResume, kTestChildCid);
    pqReceiveBytes(&f, input, sizeof(input));
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && lineIsAlive(f.parent_l) && ! pqChildDeliveries(&f) && ! pqResumes &&
                   grant.commits == 1 && grant.settlements == 1 && grant.delivered &&
                   parseFrames(f.capture, f.trace.capture_len, frames, 4) == 4 && frames[2].flags == kMuxFlagData &&
                   frames[2].length == 1 && frames[2].data[0] == 17 && frames[3].flags == kMuxFlagClose,
               "crossed reply lost the accepted writer or reached the departed reader");
    fixtureTeardown(&f);
}

static void caseGrantPassesTurn(bool reject)
{
    twfSetCase("a queued grant denial or a peer-held writer passes its turn without a second pop");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 8192, 7168, 4096);
    pqFillWriters(&f, 1024, 5120);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    line_t     *young  = pqSibling(&f, parent, 102);
    pq_grant_t  older = {.result = reject ? kDeliveryDrop : kDeliveryAccept}, later = {.result = kDeliveryAccept};
    bool        first = false, second = false;
    twfRequire(pqWriteGranted(&f, f.child_l, pqChargedBuffer(3072), &older, &first) == kTunnelPayloadQueued &&
                   pqWriteGranted(&f, young, pqChargedBuffer(256), &later, &second) == kTunnelPayloadQueued && first &&
                   second && ! older.commits && ! later.commits && bufferqueueGetCharge(&pqOutput(&f)->pending) == 6144,
               "a younger fitting writer jumped a pending turn");
    if (! reject)
    {
        uint8_t signal[kMuxFrameLength];
        writeFrameHeader(signal, 0, kMuxFlagFlowPause, kTestChildCid);
        pqReceiveBytes(&f, signal, sizeof(signal));
    }
    else
    {
        pqPauseAt = 1;
        pqReleaseParent(&f);
    }
    muxTestSettle();
    twfRequire(older.commits == (unsigned) reject && older.settlements == (unsigned) reject && ! older.delivered &&
                   later.commits == 1 && later.settlements == 1 && later.delivered &&
                   bufferqueueGetCharge(&pqOutput(&f)->pending) == (reject ? 5376U : 6400U),
               "the eligible successor waited for unrelated capacity");
    pqReleaseParent(&f);
    if (! reject)
    {
        twfRequire(! older.commits && linePayloadParked(f.child_l, ! kReceiveUp),
                   "a capacity release cleared a peer hold");
        uint8_t signal[kMuxFrameLength];
        writeFrameHeader(signal, 0, kMuxFlagFlowResume, kTestChildCid);
        pqReceiveBytes(&f, signal, sizeof(signal));
        muxTestSettle();
    }
    frame_view_t   frames[5];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 5);
    twfRequire(older.commits == 1 && older.settlements == 1 && older.delivered == ! reject && later.commits == 1 &&
                   count == (reject       ? 3U
                             : kReceiveUp ? 4U
                                          : 5U) &&
                   frames[2].cid == 102 && (reject || frames[count - 1].cid == kTestChildCid) &&
                   ! parent->parent_state->writer_head && ! parent->parent_state->writer_tail,
               "writer turn settlement did not preserve the eligible order");
    fixtureTeardown(&f);
}

static void caseDirectOnly(bool empty, bool earlier_handoff)
{
    twfSetCase("single oversized storage waits for one direct handoff without consuming a second buffer");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 2048, 1536, 256);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    if (earlier_handoff)
    {
        line_t *sibling = pqSibling(&f, parent, 100);
        if (kReceiveUp)
            tunnelBlockDownstreamPayload(f.prev, f.parent_l);
        else
            tunnelBlockUpstreamPayload(f.next, f.parent_l);
        pqSend(f.mux, sibling, pqChargedBuffer(512));
        muxTestSettle();
        twfRequire(linePayloadParked(f.parent_l, ! kReceiveUp) && ! pqDeliveries,
                   "older carrier delivery was not parked at its receiver");
    }
    else
        pqParentPause(&f);
    pq_grant_t grant  = {.result = kDeliveryAccept};
    bool       marker = false;
    sbuf_t    *input  = pqChargedBuffer(3072);
    if (empty)
        sbufSetLength(input, 0);
    twfRequire(pqWriteGranted(&f, f.child_l, input, &grant, &marker) == kTunnelPayloadQueued && marker &&
                   ! grant.commits && ! grant.settlements && ! pqDeliveries &&
                   lineQueuedPayloadCount(f.child_l, ! kReceiveUp) == 1 &&
                   ! bufferqueueGetCharge(&pqOutput(&f)->pending),
               "direct-only candidate did not stay owned by WW");
    if (earlier_handoff)
    {
        if (kReceiveUp)
            tunnelUnblockDownstreamPayload(f.prev, f.parent_l);
        else
            tunnelUnblockUpstreamPayload(f.next, f.parent_l);
        muxTestSettle();
    }
    else
        pqReleaseParent(&f);
    frame_view_t   frames[3];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 3);
    twfRequire(count == earlier_handoff + 1U + ! kReceiveUp && grant.commits == 1 && grant.settlements == 1 &&
                   grant.delivered && frames[count - 1].flags == kMuxFlagData &&
                   frames[count - 1].cid == kTestChildCid && frames[count - 1].length == ! empty &&
                   ! parent->parent_state->writer_head,
               "empty or direct-only output did not advance after the prior handoff settled");
    fixtureTeardown(&f);
}

/* Cap representable slots independently of the deque byte limit. */
static const buffer_queue_t *pqTwoSlots;
bool                         __real_bufferqueueCanReserveExtra(const buffer_queue_t *, size_t);
bool                         __wrap_bufferqueueCanReserveExtra(const buffer_queue_t *, size_t);
bool                         __wrap_bufferqueueCanReserveExtra(const buffer_queue_t *queue, size_t count)
{
    if (queue == pqTwoSlots && bufferqueueGetEntryCount(queue) + count > 2)
        return false;
    return __real_bufferqueueCanReserveExtra(queue, count);
}

typedef enum
{
    kCancelAbort,
    kCancelPeer,
    kCancelCarrier,
    kCancelExpiry,
    kCancelShutdown,
    kCancelInputOverflow,
    kCancelNone
} pq_wait_end_t;

static void pqCancelWriter(pq_fixture_t *f, pq_wait_end_t end, bool controls)
{
    if (controls)
    {
        // An older writer is already parked at Mux. Queue two reactions
        // there before a different line asks the Mux slot to retire.
        wloopEnterOperation();
        pqChildPause(f->mux, f->child_l);
        pqChildResume(f->mux, f->child_l);
        twfRequire(lineRunnableEventCount(f->child_l) == 2, "the older pressure controls did not queue at Mux");
    }
    switch (end)
    {
    case kCancelAbort:
        tunnelFailLine(f->mux, f->child_l);
        break;
    case kCancelPeer: {
        uint8_t signal[kMuxFrameLength];
        writeFrameHeader(signal, 0, kMuxFlagClose, kTestChildCid);
        pqReceiveBytes(f, signal, sizeof(signal));
        break;
    }
    case kCancelCarrier:
        // A local retirement detaches children during Mux cleanup. A
        // transport Finish must first withdraw its own Pause.
        if (controls)
            tunnelCloseFrom(f->mux, f->parent_l);
        else
            pqLoseFixtureParent(f, f->parent_l);
        break;
    case kCancelExpiry:
        muxAdvanceToDeadline(f->child_l);
        break;
    case kCancelShutdown:
        pqQuiesce(f->mux, 0, wwLifecycleProcessShutdown());
        tunnelDispatchQuiesce(&f->env.worker);
        tunnelDispatchDrain(&f->env.worker);
        // WW cancels held work. Idle carrier ownership remains with
        // MuxClient or MuxServer's previous endpoint.
#ifndef MUX_OUTPUT_CLIENT
        if (lineIsAlive(f->parent_l))
            tunnelFailLine(f->prev, f->parent_l);
#endif
        pqStop(f->mux, 0, wwLifecycleProcessShutdown());
        break;
    case kCancelInputOverflow:
        pqSend(f->mux, f->child_l, pqChargedBuffer(512));
        break;
    case kCancelNone:
        break;
    }
    if (controls)
    {
        // Only the two pressure controls and the action discarding the
        // uncommitted writer can run. Close waits at this Mux slot.
        twfRequire(f->child_l->close_deadline_ms && ! lineCanStartWork(f->child_l, f->mux) &&
                       linePayloadParked(f->child_l, ! kReceiveUp) && lineRunnableEventCount(f->child_l) == 3,
                   "companion close bypassed earlier writer input or blocked its pressure controls");
        if (end == kCancelCarrier)
            muxAdvanceToDeadline(f->child_l);
        wloopLeaveOperation(f->env.loop);
    }
    muxTestSettle();
    if (controls)
        twfRequire(f->child_l->aborting == (end == kCancelCarrier),
                   "the pending retirement lost its deadline or aborted before expiry");
    if (lineIsAlive(f->parent_l))
        pqReleaseParent(f);
    muxClockUs = 0;
}

static void caseWriterCancellation(pq_wait_end_t end, bool controls)
{
    twfSetCase("canceling a parked writer settles its one grant and suppresses uncommitted output");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 32768, 24576, 0);
    pqFillWriters(&f, 16384, 0);
    buffer_budget_t input;
    const size_t    cost = 17024 + tunnelQueuedEventSize();
    if (end == kCancelInputOverflow)
    {
        bufferbudgetInit(&input, (buffer_budget_cost_t) {SIZE_MAX, cost});
        twfRequire(lineTryRebindBudget(f.mux, f.child_l, ! kReceiveUp, &input, cost), "writer override failed");
    }
    pq_grant_t grant  = {.result = kDeliveryAccept};
    bool       marker = false;
    twfRequire(pqWriteGranted(&f, f.child_l, pqChargedBuffer(17024), &grant, &marker) == kTunnelPayloadQueued &&
                   marker && ! grant.commits && ! grant.settlements &&
                   lineQueuedCost(f.child_l, ! kReceiveUp).charge == cost && linePayloadParked(f.child_l, ! kReceiveUp),
               "the cancellation target did not retain the original Payload");
    if (end == kCancelExpiry)
        pqFinish(f.mux, f.child_l);
    pqCancelWriter(&f, end, controls);
    const bool lost = end == kCancelCarrier || end == kCancelShutdown;
    twfRequire(! lineIsAlive(f.child_l) && lineIsAlive(f.parent_l) == ! lost && ! grant.commits &&
                   grant.settlements == 1 && ! grant.delivered && marker &&
                   ! lineQueuedCost(f.child_l, ! kReceiveUp).charge,
               "a canceled delivery committed its grant, retained charge or killed an unrelated stream");
    if (end == kCancelInputOverflow)
        bufferbudgetAssertEmpty(&input);
    if (! lost)
    {
        pq_state_t  *parent = lineGetState(f.parent_l, f.mux);
        const bool   owed   = kReceiveUp && end != kCancelPeer;
        frame_view_t frames[2];
        twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, 2) == 1U + owed && frames[0].cid == 100 &&
                       frames[0].flags == kMuxFlagData &&
                       (! owed || (frames[1].cid == kTestChildCid && frames[1].flags == kMuxFlagClose)) &&
                       parent->children_count == 1 && ! parent->parent_state->writer_head &&
                       ! parent->parent_state->writer_tail,
                   "canceling a writer left a turn or published extra wire bytes");
    }
    else
        twfRequire(! pqDeliveries, "the stalled carrier published an unsent record during teardown");
    fixtureTeardown(&f);
}

#ifdef MUX_OUTPUT_CLIENT
static void caseDeferredEmptyPair(pq_wait_end_t end, bool direct)
{
    twfSetCase("an empty connection keeps one deferred Open and Close under its original deadline");
    pq_fixture_t f;
    pqSetup(&f);
    if (direct)
    {
        pqWriterLimits(&f, 256, 128, 0);
        pqParentPause(&f);
    }
    else
    {
        pqWriterLimits(&f, 8192, 7168, 0);
        pqFillWriters(&f, 8192, 0);
    }
    pq_state_t *child  = lineGetState(f.child_l, f.mux);
    pq_state_t *parent = child->parent;
    pqFinish(f.mux, f.child_l);
    muxTestSettle();
    const uint64_t deadline = f.child_l->close_deadline_ms;
    twfRequire(deadline && tunnelFinishIsDeferred(f.mux, f.child_l) && child->writer && ! child->open_frame_submitted &&
                   parent->parent_state->writer_head == child->writer &&
                   parent->parent_state->writer_tail == child->writer && ! pqDeliveries &&
                   bufferqueueGetCharge(&pqOutput(&f)->pending) == (direct ? 0U : 8192U),
               "a blocked empty pair did not preserve the CID and its single obligation");
    twfRequire(wloopProcessEvents(f.env.loop, 0) == 0 && ! pqDeliveries && f.child_l->close_deadline_ms == deadline,
               "a waiting empty pair polled or refreshed the deadline");
    pqCancelWriter(&f, end, false);
    const bool lost = end == kCancelCarrier || end == kCancelShutdown;
    const bool sent = end == kCancelNone;
    twfRequire(! lineIsAlive(f.child_l) && f.child_l->aborting == ! sent && lineIsAlive(f.parent_l) == ! lost,
               "the deferred empty pair bypassed its deadline, failed the carrier or stranded the child");
    frame_view_t   frames[3];
    const unsigned prior = ! direct && ! lost;
    twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, 3) == prior + 2U * sent &&
                   pqDeliveries == prior + sent &&
                   (! prior || (frames[0].flags == kMuxFlagData && frames[0].cid == 100)) &&
                   (! sent || (frames[prior].flags == kMuxFlagOpen && frames[prior].cid == kTestChildCid &&
                               frames[prior + 1].flags == kMuxFlagClose && frames[prior + 1].cid == kTestChildCid)),
               "a deferred pair was reordered, split across submissions or published after cancellation");
    if (! lost)
        twfRequire(! parent->parent_state->writer_head && ! parent->parent_state->writer_tail,
                   "an empty connection left a stale turn");
    fixtureTeardown(&f);
}

static void casePairFairness(void)
{
    twfSetCase("Data, an empty connection and later Data take turns in request order");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 4160, 4128, 0);
    pqFillWriters(&f, 4096, 0);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    line_t     *first  = pqSibling(&f, parent, 101);
    line_t     *last   = pqSibling(&f, parent, 102);
    pqSend(f.mux, first, pqChargedBuffer(512));
    pqFinish(f.mux, f.child_l);
    pqSend(f.mux, last, pqChargedBuffer(256));
    muxTestSettle();
    twfRequire(tunnelFinishIsDeferred(f.mux, f.child_l) && linePayloadParked(first, true) &&
                   linePayloadParked(last, true) && ! pqDeliveries,
               "an empty connection overtook Data or a younger writer overtook the pair");
    pqReleaseParent(&f);
    frame_view_t frames[5];
    twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, 5) == 5 && pqDeliveries == 4 &&
                   frames[0].cid == 100 && frames[1].cid == 101 && frames[2].cid == kTestChildCid &&
                   frames[2].flags == kMuxFlagOpen && frames[3].cid == kTestChildCid &&
                   frames[3].flags == kMuxFlagClose && frames[4].cid == 102 && ! parent->parent_state->writer_head &&
                   ! lineIsAlive(f.child_l),
               "Data and deferred empty turns did not preserve one shared order");
    fixtureTeardown(&f);
}
#endif

static void pqImpossibleSettlement(void *context, bool delivered)
{
    pq_fixture_t *f = pqFixture;
    twfRequire(f->child_l->aborting &&
                   f->parent_l->aborting == ((pq_state_t *) lineGetState(f->child_l, f->mux))->open_frame_submitted &&
                   ! pqDeliveries,
               "oversize settlement ran before child and carrier admission closed");
    pqSettle(context, delivered);
}

static void caseImpossibleGrant(bool established)
{
    twfSetCase("a permanently oversized split batch refuses before grant commit and never retries");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 2U * kMuxMaxDataFrameLength, kMuxMaxDataFrameLength, 0);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = established;
    pq_state_t               *parent                                      = lineGetState(f.parent_l, f.mux);
    line_t                   *sibling                                     = pqSibling(&f, parent, 100);
    pq_grant_t                grant                                       = {.result = kDeliveryAccept};
    bool                      marker                                      = false;
    tunnel_payload_delivery_t delivery                                    = pqGrant(&grant);
    delivery.settle                                                       = pqImpossibleSettlement;
    twfRequire(tunnelSubmitPayload(pqSource(&f),
                                   f.child_l,
                                   ! kReceiveUp,
                                   makePatternPayload(&f, 2U * kMuxMaxDataFrameLength),
                                   &marker,
                                   &delivery) == kTunnelPayloadRefused &&
                   ! marker,
               "impossible split batch claimed admission");
    muxTestSettle();
    twfRequire(! grant.commits && grant.settlements == 1 && ! grant.delivered && ! pqDeliveries &&
                   ! lineIsAlive(f.child_l) && f.child_l->aborting && lineIsAlive(f.parent_l) == ! established &&
                   lineIsAlive(sibling) == ! established,
               "oversized batch committed, emitted a prefix or applied the wrong CID policy");
    fixtureTeardown(&f);
}

static void caseCarrierQueueRefusal(void)
{
    twfSetCase("an admitted writer can hit the carrier's independent WW budget");
    pq_fixture_t f;
    pqSetup(&f);
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {SIZE_MAX, 1});
    twfRequire(lineTryRebindBudget(f.mux, f.parent_l, ! kReceiveUp, &budget, 1), "carrier override failed");
    pq_grant_t grant  = {.result = kDeliveryAccept};
    bool       marker = false;
    twfRequire(pqWriteGranted(&f, f.child_l, pqChargedBuffer(512), &grant, &marker) == kTunnelPayloadInline && marker &&
                   grant.commits == 1 && grant.settlements == 1 && grant.delivered,
               "writer admission was incorrectly tied to WW carrier capacity");
    muxTestSettle();
    twfRequire(! lineIsAlive(f.parent_l) && f.parent_l->aborting && ! lineIsAlive(f.child_l) && ! pqDeliveries,
               "a WW target refusal retained the failed carrier or published uncharged output");
    bufferbudgetAssertEmpty(&budget);
    fixtureTeardown(&f);
}

static void pqBatchDestination(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    pqSink(t, line, sbufEnsureOrdinary(lineGetBufferPool(line), buf));
}

static void caseDelayedBatch(bool slots, bool splice)
{
    twfSetCase("a split batch waits for one missing slot or byte and keeps both pieces intact");
    pq_fixture_t f;
    pqSetup(&f);
    enum
    {
        kLength   = kMuxMaxDataFrameLength + 3,
        kPrevious = 512
    };
    sbuf_t *input;
#if WW_HAVE_SPLICE
    if (splice)
    {
        if (! pqHaveMaximumPipe(&f))
        {
            fixtureTeardown(&f);
            return;
        }
        pqBatchLength = kLength;
        input         = pqLargeSplice(&f);
    }
    else
#endif
        input = makePatternPayload(&f, kLength);
    f.capture                       = memoryReAllocate(f.capture, kLength + 256);
    f.trace.capture                 = f.capture;
    f.trace.capture_capacity        = kLength + 256;
    pqParentSink(&f)->pqPayloadSlot = pqBatchDestination;
    mux_encoding_t geometry;
    twfRequire(muxMeasureEncoding(f.env.pool, input, ! kReceiveUp, &geometry) == kMuxEncodeSuccess &&
                   geometry.slots == 2,
               "failed to size the two-piece writer");
    const uint32_t limit = (uint32_t) geometry.charge + kPrevious - ! slots;
    pqWriterLimits(&f, limit, limit - 1, 0);
    pqFillWriters(&f, kPrevious, 0);
    buffer_queue_t *queue = &pqOutput(&f)->pending;
    if (slots)
        pqTwoSlots = queue;
    const size_t cost   = sbufGetQueueCharge(input) + tunnelQueuedEventSize();
    pq_grant_t   grant  = {.result = kDeliveryAccept};
    bool         marker = false;
    twfRequire(pqWriteGranted(&f, f.child_l, input, &grant, &marker) == kTunnelPayloadQueued && marker &&
                   ! grant.commits && ! grant.settlements && ! pqDeliveries && bufferqueueGetEntryCount(queue) == 1 &&
                   bufferqueueGetCharge(queue) == kPrevious && lineQueuedCost(f.child_l, ! kReceiveUp).charge == cost &&
                   linePayloadParked(f.child_l, ! kReceiveUp),
               "the blocked batch consumed a grant or published a prefix");
    pqPauseAt = 1;
    pqReleaseParent(&f);
    pqTwoSlots = NULL;
    twfRequire(pqDeliveries == 1 && grant.commits == 1 && grant.settlements == 1 && grant.delivered &&
                   bufferqueueGetEntryCount(queue) == 2 && bufferqueueGetCharge(queue) <= geometry.charge &&
                   (splice || bufferqueueGetCharge(queue) == geometry.charge) &&
                   ! lineQueuedCost(f.child_l, ! kReceiveUp).charge,
               "the previous pop did not admit the whole batch atomically");
    pqReleaseParent(&f);
    frame_view_t   frames[4];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 4);
    const unsigned first = kReceiveUp ? 1U : 2U;
    twfRequire(count == first + 2 && frames[0].cid == 100 && frames[0].length == 1 &&
                   (kReceiveUp || (frames[1].cid == kTestChildCid && frames[1].flags == kMuxFlagOpen)) &&
                   frames[first].length == kMuxMaxDataFrameLength && frames[first + 1].length == 3 &&
                   ! bufferqueueGetCharge(queue) && grant.settlements == 1,
               "retry changed the split boundary, duplicated Open or retained output");
#ifdef MUX_OUTPUT_CLIENT
    requireReassembledPattern(frames, count, first, kLength);
#else
    requireReassembledPattern(frames + first, count - first, kLength);
#endif
    fixtureTeardown(&f);
}

static void caseWriterReuse(void)
{
    twfSetCase("a canceled writer leaves no late wake on the next occupant of its line");
    pq_fixture_t f;
    pqSetup(&f);
    pqWriterLimits(&f, 32768, 24576, 0);
    pqFillWriters(&f, 16384, 0);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    pq_grant_t  grant  = {.result = kDeliveryAccept};
    bool        marker = false;
    twfRequire(pqWriteGranted(&f, f.child_l, pqChargedBuffer(17024), &grant, &marker) == kTunnelPayloadQueued &&
                   marker && linePayloadParked(f.child_l, ! kReceiveUp),
               "the writer did not wait for a carrier pop");
    tunnelFailLine(f.mux, f.child_l);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! parent->parent_state->writer_head && ! grant.commits &&
                   grant.settlements == 1 && ! grant.delivered,
               "the canceled writer held its turn or failed to settle");

    mux_frame_observer_t **cursor = &f.observers;
    while (*cursor && (*cursor)->line != f.child_l)
        cursor = &(*cursor)->next;
    twfRequire(*cursor != NULL, "lost the test's child observer");
    mux_frame_observer_t *removed = *cursor;
    *cursor                       = removed->next;
    twfReleaseObservedLine(removed->line);
    memoryFree(removed);
    line_t *fresh = frameChild(&f, f.parent_l, 101, true);
#if BYPASS_GENERIC_POOL != 1
    twfRequire(fresh == f.child_l, "fixture did not exercise reuse of the same line");
#endif
    f.child_l = fresh;
    pqReleaseParent(&f);
    twfRequire(lineCanStartWork(fresh, f.mux) && ! grant.commits && grant.settlements == 1 &&
                   ! lineQueuedCost(fresh, ! kReceiveUp).charge && ! frameCost(fresh).charge &&
                   ! linePayloadAttempts(fresh, ! kReceiveUp),
               "a late wake delivered to or closed a reused line");
    pqSend(f.mux, fresh, pqChargedBuffer(512));
    muxTestSettle();
    frame_view_t   frames[3];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 3);
    twfRequire(count == 2U + kReceiveUp && frames[0].cid == 100 &&
                   (! kReceiveUp || (frames[1].cid == kTestChildCid && frames[1].flags == kMuxFlagClose)) &&
                   frames[count - 1].cid == 101 && frames[count - 1].flags == kMuxFlagData,
               "old or duplicate wire output reached the reused association");
    fixtureTeardown(&f);
}

static line_t *pqRefillChild;

/* A required control races an already selected Data turn. The carrier
 * sink queues a signal to this CID before returning from the first pop.
 * Handle that signal at Mux with the real control admission path. */
static void pqRefillControl(tunnel_t *t, line_t *line)
{
    pq_fixture_t *f     = pqFixture;
    pq_state_t   *child = lineGetState(line, t);
    twfRequire(line == pqRefillChild && ! linePayloadParked(f->child_l, ! kReceiveUp) &&
                   lineQueuedPayloadCount(f->child_l, ! kReceiveUp) == 1,
               "the competing control did not run between selection and entry");
    pqRefillChild = NULL;
    muxReactiveSignal(child, true);
    twfRequire(muxSendControlFrame(t, f->parent_l, child->parent, line, child->connection_id, kMuxFlagFlowPause),
               "an essential control could not use the selected writer's available space");
}

static void pqPopForRefill(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    pqSink(t, line, buf);
    if (pqDeliveries == 1)
        pqChildPause(pqFixture->mux, pqRefillChild);
}

static void caseWriterRecheck(bool throttle)
{
    twfSetCase(throttle ? "a control crossing high water preserves the selected capacity turn"
                        : "a refill before entry makes the selected turn wait again without losing priority");
    pq_fixture_t f;
    pqSetup(&f);
    const uint32_t after = 5120 + (uint32_t) pooledBufferCharge(f.env.pool, true);
    pqWriterLimits(&f, 8192, throttle ? after : 7168, 4096);
    pqFillWriters(&f, 1024, 5120);
    pq_state_t *parent = lineGetState(f.parent_l, f.mux);
    pqRefillChild      = pqSibling(&f, parent, 102);
    line_t    *later   = pqSibling(&f, parent, 103);
    pq_grant_t grant   = {.result = kDeliveryAccept};
    bool       marker  = false;
    twfRequire(pqWriteGranted(&f, f.child_l, pqChargedBuffer(3072), &grant, &marker) == kTunnelPayloadQueued &&
                   marker && linePayloadParked(f.child_l, ! kReceiveUp),
               "the oldest writer did not wait for space");
    mux_writer_wait_t *first        = parent->parent_state->writer_head;
    pqParentSink(&f)->pqPayloadSlot = pqPopForRefill;
    if (kReceiveUp)
        f.mux->fnPauseD = pqRefillControl;
    else
        f.mux->fnPauseU = pqRefillControl;
    pqPauseAt = 1;
    pqReleaseParent(&f);
    twfRequire(! pqRefillChild && ! grant.commits && ! grant.settlements &&
                   first == parent->parent_state->writer_head && linePayloadParked(f.child_l, ! kReceiveUp) &&
                   bufferqueueGetCharge(&pqOutput(&f)->pending) == after && pqOutput(&f)->sources_throttled == throttle,
               "retry changed the selected turn or committed despite a competing control");
    pqSend(f.mux, later, pqChargedBuffer(256));
    twfRequire(linePayloadParked(later, ! kReceiveUp) && bufferqueueGetCharge(&pqOutput(&f)->pending) == after,
               "the second wait let a younger writer bypass the older one");
    pqReleaseParent(&f);
    frame_view_t   frames[6];
    const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, 6);
    twfRequire(count == 5U + ! kReceiveUp && grant.commits == 1 && grant.settlements == 1 && grant.delivered &&
                   frames[0].cid == 100 && frames[1].cid == 101 && frames[2].flags == kMuxFlagFlowPause &&
                   frames[2].cid == 102 && frames[count - 2].cid == kTestChildCid && frames[count - 1].cid == 103 &&
                   ! parent->parent_state->writer_head,
               "refill and retry reordered output or stranded a later waiter");
    fixtureTeardown(&f);
}

static bool pqObserveBeforePark(void *context, size_t charge, bool parked)
{
    pq_fixture_t *f = context;
    if (charge)
        twfRequire(parked && ! f->parent_l->aborting,
                   "the admission probe initiated carrier cleanup before WW retained the event");
    return true;
}

static void caseCarrierExpiryDuringAdmission(void)
{
    twfSetCase("a pure writer check sees carrier expiry and parking starts the abort before the sweep");
    pq_fixture_t f;
    pqSetup(&f);
    const bool  up      = ! kReceiveUp;
    pq_state_t *parent  = lineGetState(f.parent_l, f.mux);
    line_t     *sibling = pqSibling(&f, parent, 100);
    if (up)
        tunnelBlockUpstreamPayload(pqParentSink(&f), f.parent_l);
    else
        tunnelBlockDownstreamPayload(pqParentSink(&f), f.parent_l);
    pqSend(f.mux, sibling, pqChargedBuffer(512));
    muxTestSettle();
    tunnelCloseAfterInput(pqParentSink(&f), f.parent_l, up);
    muxTestSettle();
    twfRequire(linePayloadParked(f.parent_l, up) && f.parent_l->close_deadline_ms &&
                   lineCanStartWork(f.parent_l, f.mux) && ! pqDeliveries,
               "the carrier needs an earlier parked delivery and a live Mux endpoint");
    muxAdvanceToDeadline(f.parent_l);
    twfRequire(! tunnelOutputOpen(f.mux, f.parent_l, up) && ! f.parent_l->aborting,
               "a read-only check started teardown or allowed expired output");
    buffer_budget_t writer;
    bufferbudgetInit(&writer, (buffer_budget_cost_t) {SIZE_MAX, 8192});
    const tunnel_budget_observer_t observer = {.context = &f, .update = pqObserveBeforePark};
    twfRequire(lineTryRebindBudget(f.mux, f.child_l, up, &writer, 8192), "writer budget override failed");
    lineObserveBudget(f.mux, f.child_l, up, &observer);
    pq_grant_t grant  = {.result = kDeliveryAccept};
    bool       marker = false;
    wloopEnterOperation();
    twfRequire(pqWriteGranted(&f, f.child_l, pqChargedBuffer(512), &grant, &marker) == kTunnelPayloadQueued && marker &&
                   ! grant.commits && ! grant.settlements && f.parent_l->aborting && linePayloadParked(f.child_l, up),
               "an expired carrier committed a grant or left expiry to a timer sweep");
    // The following carrier teardown can enqueue its own close record.
    // Only the writer's admission is required to precede carrier Abort.
    lineObserveBudget(f.mux, f.child_l, up, NULL);
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.parent_l) && ! lineIsAlive(f.child_l) && ! lineIsAlive(sibling) && ! grant.commits &&
                   grant.settlements == 1 && ! grant.delivered && ! pqDeliveries,
               "carrier expiry lost a settlement or published late bytes");
    bufferbudgetAssertEmpty(&writer);
    fixtureTeardown(&f);
    muxClockUs = 0;
}

static void runWriterCases(void)
{
    caseDepartedReader(false);
    caseDepartedReader(true);
    caseCarrierExpiryDuringAdmission();
    caseWriterRecheck(false);
    caseWriterRecheck(true);
    caseWriterReuse();

    caseDelayedBatch(false, false);
    caseDelayedBatch(true, false);
#if WW_HAVE_SPLICE
    caseDelayedBatch(false, true);
    caseDelayedBatch(true, true);
#endif

    caseCarrierQueueRefusal();
    caseImpossibleGrant(true);
#ifdef MUX_OUTPUT_CLIENT
    caseImpossibleGrant(false);
    casePairFairness();
    caseDeferredEmptyPair(kCancelNone, true);
    caseDeferredEmptyPair(kCancelNone, false);
#endif
    for (pq_wait_end_t end = kCancelAbort; end < kCancelNone; ++end)
    {
        caseWriterCancellation(end, false);
        if (end == kCancelPeer || end == kCancelCarrier)
            caseWriterCancellation(end, true);
#ifdef MUX_OUTPUT_CLIENT
        if (end != kCancelInputOverflow && end != kCancelPeer)
            caseDeferredEmptyPair(end, false);
#endif
    }
    for (unsigned flags = 0; flags < 4; ++flags)
    {
        caseWriterShortage((flags & 1) != 0, true, (flags & 2) != 0);
        if (! kReceiveUp)
            caseWriterShortage((flags & 1) != 0, false, (flags & 2) != 0);
        caseDirectOnly((flags & 1) != 0, (flags & 2) != 0);
    }
    caseGrantPassesTurn(false);
    caseGrantPassesTurn(true);
}
