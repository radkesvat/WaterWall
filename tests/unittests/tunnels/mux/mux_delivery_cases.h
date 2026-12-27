#pragma once

/*
 * Included by both frame suites. These cases measure WW records on the
 * application's downstream direction or the service's upstream direction.
 * The carrier sink and child sink are independent, including during Abort.
 */
typedef struct
{
    unsigned          commits, settlements;
    bool              delivered;
    delivery_result_t result;
} pq_grant_t;

static delivery_result_t pqCommit(void *context)
{
    pq_grant_t *grant = context;
    ++grant->commits;
    return grant->result;
}

static void pqSettle(void *context, bool delivered)
{
    pq_grant_t *grant = context;
    ++grant->settlements;
    grant->delivered = delivered;
}

static tunnel_payload_delivery_t pqGrant(pq_grant_t *grant)
{
    return (tunnel_payload_delivery_t) {.context = grant, .commit = pqCommit, .settle = pqSettle};
}

static size_t pqSiblingBytes;
static void   pqAdmissionSink(tunnel_t *receiver, line_t *line, sbuf_t *buf)
{
    discard receiver;
    twfRequire(line != pqFixture->child_l && sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 0x71,
               "a failed arrival reached the application or displaced its writable sibling");
    ++pqSiblingBytes;
    lineReuseBuffer(line, buf);
}

static void caseArrivalBudget(bool node_budget, bool child_limit, bool parent_limit)
{
    twfSetCase("a one-byte excess aborts only the arriving CID, preserving older charges until cancellation");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts                = tunnelGetState(f.mux);
    pq_state_t  *parent            = lineGetState(f.parent_l, f.mux);
    pq_state_t  *arriving          = lineGetState(f.child_l, f.mux);
    arriving->open_frame_submitted = true;
    line_t      *older             = pqSibling(&f, parent, 100);
    line_t      *sibling           = pqSibling(&f, parent, 101);
    const size_t cost              = decodedCost(f.env.pool, 1);
    const size_t medium            = decodedCost(f.env.pool, 4097);
    const size_t target            = cost + medium;
    const size_t aggregate         = target + 2 * medium;
    setReceiveLimits(parent, &ts->limits, ts->limits.child_buffer_limit, (uint32_t) (aggregate - parent_limit));
    if (node_budget)
        pqBudgetFixtureParent(&f, 1);
    buffer_budget_t *budget = &parent->parent_state->receive->budget;
    twfRequire(lineTryRebindBudget(f.mux, f.child_l, kReceiveUp, budget, target - child_limit),
               "failed to set the arrival's independent WW ceiling");
    for (unsigned i = 0; i < 2; ++i)
        twfRequire(queueDecoded(lineGetState(older, f.mux), makePatternPayload(&f, 4097)),
                   "failed to retain the larger older stream");
    twfRequire(frameCost(older).charge == 2 * medium && frameCost(older).charge > target,
               "the older stream needs to hold more than the tested child");
    frameBlock(&f, f.child_l);
    bool                      admitted = false;
    pq_grant_t                grant    = {.result = kDeliveryAccept};
    tunnel_payload_delivery_t delivery = pqGrant(&grant);
    sbuf_t                   *buf      = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(buf, 1);
    sbufWriteUI8(buf, 0x33);
    twfRequire(tunnelSubmitPayload(f.mux, f.child_l, kReceiveUp, buf, &admitted, &delivery) == kTunnelPayloadQueued &&
                   admitted && ! grant.commits && ! grant.settlements && frameCost(f.child_l).charge == cost,
               "a blocked delivery failed to keep its original grant and charge");
    const bool fail = child_limit || parent_limit;
    uint8_t    input[4 * kMuxFrameLength + 4097 + 3];
    size_t     count = appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 4097, 0x55);
    if (fail)
    {
        count = appendInputFrame(input, count, kTestChildCid, kMuxFlagData, 1, 0x99);
        count = appendInputFrame(input, count, 101, kMuxFlagData, 1, 0x71);
    }
    count          = appendInputFrame(input, count, UINT32_MAX, kMuxFlagData, 1, 0x22);
    pqSiblingBytes = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqAdmissionSink;
#else
    f.next->fnPayloadU = pqAdmissionSink;
#endif
    wloopEnterOperation();
    pqReceiveBytes(&f, input, (uint32_t) count);
    twfRequire(f.child_l->aborting == fail && ! grant.commits && ! grant.settlements &&
                   frameCost(f.child_l).charge == (fail ? cost : target) && frameCost(older).charge == 2 * medium &&
                   frameCost(sibling).charge == (fail ? cost : 0) &&
                   bufferbudgetGetUsage(budget).charge == (fail ? 2 * medium + 2 * cost : aggregate),
               "refusal charged a prefix, dropped existing grants early or displaced a sibling");
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    if (! fail)
    {
        twfRequire(frameQueued(f.child_l) == 2 && frameCost(f.child_l).charge == target &&
                       bufferbudgetGetUsage(budget).charge == aggregate,
                   "an exact fit at both receive limits was rejected");
        uint8_t close[kMuxFrameLength];
        writeFrameHeader(close, 0, kMuxFlagClose, kTestChildCid);
        pqReceiveBytes(&f, close, sizeof(close));
        muxTestSettle();
        twfRequire(! pqDeliveries, "the ordered close at capacity echoed the peer Close");
    }
    else
    {
        frame_view_t control;
        twfRequire(pqSiblingBytes == 1 && pqDeliveries == 1 &&
                       parseFrames(f.capture, f.trace.capture_len, &control, 1) == 1 &&
                       control.flags == kMuxFlagClose && control.cid == kTestChildCid,
                   "arrival overflow failed to signal its own CID once or stranded the same-read sibling");
    }
    twfRequire(! lineIsAlive(f.child_l) && f.child_l->aborting && ! grant.commits && grant.settlements == 1 &&
                   ! grant.delivered && admitted && ! f.trace.next_finish && ! f.trace.prev_finish &&
                   lineIsAlive(older) && lineIsAlive(sibling) && parent->children_count == 2 &&
                   bufferbudgetGetUsage(budget).charge == 2 * medium,
               "Abort failed to settle the queued grant, or reported success");
    if (node_budget)
        twfRequire(atomicLoadU64Relaxed(&ts->memory_budget.used) == ts->memory_budget.parent_charge,
                   "attached child admission debited the reserved parent twice");
    fixtureTeardown(&f);
}

static void caseSkewedArrival(void)
{
    twfSetCase("the aggregate receive budget keeps larger older siblings");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts     = tunnelGetState(f.mux);
    pq_state_t  *parent = lineGetState(f.parent_l, f.mux);
    line_t      *older  = f.child_l;
    for (mux_cid_t cid = 100; cid < 103; ++cid)
        discard pqSibling(&f, parent, cid);
    line_t *arriving = pqSibling(&f, parent, 103);
    exerciseSkewedArrival(f.mux, f.parent_l, older, arriving, &ts->limits, &f.trace);
    fixtureTeardown(&f);
}

static void caseUnlimitedAndTiny(bool tiny)
{
    twfSetCase("unlimited aggregate preserves a small child ceiling and exact WW record accounting");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts             = tunnelGetState(f.mux);
    pq_state_t  *child          = lineGetState(f.child_l, f.mux);
    pq_state_t  *parent         = child->parent;
    child->open_frame_submitted = true;
    const uint32_t length       = tiny ? 1 : 256U * 1024U;
    const size_t   cost         = decodedCost(f.env.pool, length);
    setReceiveLimits(parent, &ts->limits, (uint32_t) (2 * cost - 1), 0);
    frameBlock(&f, f.child_l);
    line_t *sibling = pqSibling(&f, parent, 100);
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t  *input = bufferpoolGetLargeBuffer(f.env.pool);
        unsigned len   = appendInputFrame(sbufGetMutablePtr(input), 0, kTestChildCid, kMuxFlagData, length, 0x41);
        len            = appendInputFrame(sbufGetMutablePtr(input), len, UINT32_MAX, kMuxFlagData, 1, 0x52);
        sbufSetLength(input, len);
        pqReceive(f.mux, f.parent_l, input);
        if (! i)
            twfRequire(frameQueued(f.child_l) == 1 && frameCost(f.child_l).bytes == length &&
                           frameCost(f.child_l).charge == cost &&
                           muxChildQueueUsage(parent->parent_state).charge == cost,
                       "a parsed frame lost logical length, compact storage or WW metadata");
    }
    twfRequire(f.child_l->aborting && ! lineIsAlive(f.child_l) && lineIsAlive(f.parent_l) && lineIsAlive(sibling) &&
                   ! muxChildQueueUsage(parent->parent_state).charge && ! pqChildDeliveries(&f) && pqDeliveries == 1,
               "a child-only overflow killed the wrong stream or retained charge");
    fixtureTeardown(&f);
}
static void casePeerCloseBatch(bool lose_parent)
{
    twfSetCase("peer Close retires a CID while a blocked prefix and same-read sibling keep their order");
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *parent                                                    = lineGetState(f.parent_l, f.mux);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pq_tstate_t           *ts                                             = tunnelGetState(f.mux);
    mux_reactive_worker_t *worker                                         = &ts->worker_states[0].reactive;
    line_t                *sibling                                        = pqSibling(&f, parent, 100);
    frameBlock(&f, f.child_l);
    uint8_t input[7 * kMuxFrameLength + 11 + 13 + 17];
    size_t  off = appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 11, 0x31);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagClose, 0, 0);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagData, 13, 0x7e);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagFlowPause, 0, 0);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagFlowResume, 0, 0);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagClose, 0, 0);
    off         = appendInputFrame(input, off, 100, kMuxFlagData, 17, 0x52);
    pqReceiveBytes(&f, input, (uint32_t) off);
    muxTestSettle();
    const size_t   cost     = decodedCost(f.env.pool, 11) + tunnelQueuedEventSize();
    const uint64_t deadline = f.child_l->close_deadline_ms;
    twfRequire(deadline && ! lineTunnelIsAttached(f.child_l, f.mux) &&
                   ! muxFindChildByConnectionId(parent, kTestChildCid) && lineIsAlive(sibling) &&
                   parent->children_count == 1 && ! pqPauses && ! pqResumes && ! pqDeliveries &&
                   pqChildDeliveries(&f) == 1 && f.trace.capture_len == 17 && frameQueued(f.child_l) == 1 &&
                   frameCost(f.child_l).bytes == 11 && frameCost(f.child_l).charge == cost &&
                   muxChildQueueUsage(parent->parent_state).charge == cost,
               "late Data, a control or Close overtook the blocked prefix or affected a sibling");
    if (lose_parent)
    {
        pqLoseFixtureParent(&f, f.parent_l);
        muxTestSettle();
        twfRequire(! lineIsAlive(sibling) && worker->detached_count == 1 && worker->blocked_count == 1 &&
                       worker->blocked_charge == cost && bufferbudgetGetUsage(&worker->detached).charge == cost &&
                       f.child_l->close_deadline_ms == deadline,
                   "loss of a parent with a retired endpoint lost charge or restarted its deadline");
    }
    frameUnblock(&f, f.child_l);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! f.child_l->aborting &&
                   f.trace.next_finish + f.trace.prev_finish == 1U + lose_parent && ! pqDeliveries &&
                   pqChildDeliveries(&f) == 2 && f.trace.capture_len == 28 && ! worker->detached_count,
               "retained bytes did not settle once ahead of ordered Finish");
    for (unsigned i = 0; i < 28; ++i)
        twfRequire(f.capture[i] == (i < 17 ? 0x52 : 0x31), "late Data changed pre-Close or sibling bytes");
    fixtureTeardown(&f);
}

static unsigned pqLargeRecords;
static void     pqObserveLargeRecord(tunnel_t *receiver, line_t *line, sbuf_t *buf)
{
    discard receiver;
    twfRequire(sbufGetLength(buf) == kMuxMaxDataFrameLength && sbufGetRawPtr(buf)[0] == pqLargeRecords &&
                   sbufGetRawPtr(buf)[kMuxMaxDataFrameLength - 1] == pqLargeRecords,
               "detachment changed a retained 1 MiB record");
    ++pqLargeRecords;
    lineReuseBuffer(line, buf);
}

static void caseLargeDetachedTransfer(bool refuse, bool stopping)
{
    twfSetCase("a 40 MiB receive direction transfers without falling back to the line default");
    pq_fixture_t f;
    g_pool_size = 128U * 1024U;
    pqSetup(&f);
    g_pool_size                      = kTestLargeBufferSize;
    pq_tstate_t           *ts        = tunnelGetState(f.mux);
    mux_reactive_worker_t *worker    = &ts->worker_states[0].reactive;
    ts->limits.detached_buffer_limit = 64U * kMuxMaxDataFrameLength;
    pqBudgetFixtureParent(&f, 1);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pqLargeRecords                                                        = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqObserveLargeRecord;
#else
    f.next->fnPayloadU = pqObserveLargeRecord;
#endif
    frameBlock(&f, f.child_l);
    for (unsigned i = 0; i < 40; ++i)
    {
        sbuf_t *buf = bufferpoolGetBestFit(f.env.pool, kMuxMaxBufferedFrameLength, 32);
        sbufSetLength(buf, kMuxMaxBufferedFrameLength);
        uint8_t *raw = sbufGetMutablePtr(buf);
        writeFrameHeader(raw, kMuxMaxDataFrameLength, kMuxFlagData, kTestChildCid);
        memorySet(raw + kMuxFrameLength, (uint8_t) i, kMuxMaxDataFrameLength);
        pqReceive(f.mux, f.parent_l, buf);
    }
    const size_t charge = frameCost(f.child_l).charge;
    twfRequire(frameQueued(f.child_l) == 40 && frameCost(f.child_l).bytes == 40U * kMuxMaxDataFrameLength &&
                   charge > 40U * kMuxMaxDataFrameLength && pqDeliveries == 1,
               "large receive direction did not replace its shared line allowance");
    if (refuse)
        bufferbudgetInit(&worker->detached, (buffer_budget_cost_t) {SIZE_MAX, charge - 1});
    wloopEnterOperation();
    pqLoseFixtureParent(&f, f.parent_l);
    twfRequire(! pqLargeRecords && ! f.trace.next_finish && ! f.trace.prev_finish,
               "parent loss nested a terminal callback before detachment");
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.parent_l) && lineIsAlive(f.child_l) == ! refuse && f.child_l->aborting == refuse &&
                   worker->bindings == (size_t) ! refuse && worker->blocked_count == (size_t) ! refuse &&
                   worker->blocked_charge == (refuse ? 0 : charge + tunnelQueuedEventSize()) &&
                   atomicLoadU64Relaxed(&ts->memory_budget.used) == worker->blocked_charge,
               "large transfer changed the reservation, restored a default or lost a failed binding");
    if (stopping)
    {
        pqStop(f.mux, 0, wwLifecycleProcessShutdown());
        twfRequire(worker->bindings == 1 && lineIsAlive(f.child_l),
                   "node Stop released a binding still in use by another endpoint");
        tunnelDispatchQuiesce(&f.env.worker);
        tunnelDispatchDrain(&f.env.worker);
    }
    else if (! refuse)
    {
        frameUnblock(&f, f.child_l);
        twfRequire(pqLargeRecords == 2 && ! worker->blocked_count && frameQueued(f.child_l) == 38 &&
                       atomicLoadU64Relaxed(&ts->memory_budget.used) == frameCost(f.child_l).charge,
                   "Unblock released the entire reservation instead of the two popped records");
        muxTestSettle();
    }
    const bool success = ! refuse && ! stopping;
    twfRequire(! lineIsAlive(f.child_l) && ! worker->bindings && ! worker->blocked_charge &&
                   ! atomicLoadU64Relaxed(&ts->memory_budget.used) && pqLargeRecords == (success ? 40U : 0U) &&
                   f.trace.next_finish + f.trace.prev_finish == (uint32_t) success && pqDeliveries == 1,
               "a failed transfer, worker drain or successful delivery settled the wrong obligation");
    fixtureTeardown(&f);
}

static void caseLostPartialFrame(bool blocked)
{
    twfSetCase("carrier Abort during Data fails only the CID that lost a required suffix");
    pq_fixture_t f;
    pqSetup(&f);
    pqStartStreamingChild(&f);
    pq_state_t *parent                                                    = lineGetState(f.parent_l, f.mux);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pqBudgetFixtureParent(&f, 1);
    line_t *sibling = pqSibling(&f, parent, 100);
    frameBlock(&f, sibling);
    if (blocked)
        frameBlock(&f, f.child_l);
    uint8_t input[2 * kMuxFrameLength + 4 + 8];
    size_t  off = appendInputFrame(input, 0, 100, kMuxFlagData, 4, 0x71);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagData, 8, 0x52);
    pqReceiveBytes(&f, input, (uint32_t) off - 5);
    muxTestSettle();
    twfRequire(parent->parent_state->reading_frame && parent->parent_state->read_remaining == (blocked ? 8U : 5U) &&
                   frameQueued(sibling) == 1 && pqChildDeliveries(&f) == (unsigned) ! blocked,
               "the test needs a known incomplete body and independently parked sibling");
    tunnelFailLine(f.mux, f.parent_l);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.parent_l) && ! lineIsAlive(f.child_l) && f.child_l->aborting && ! f.trace.next_finish &&
                   ! f.trace.prev_finish && ! pqDeliveries && lineIsAlive(sibling) && frameQueued(sibling) == 1 &&
                   ! sibling->aborting,
               "a truncated child reported Finish or displaced a sibling during carrier Abort");
    frameUnblock(&f, sibling);
    muxTestSettle();
    twfRequire(! lineIsAlive(sibling) && ! sibling->aborting && f.trace.next_finish + f.trace.prev_finish == 1 &&
                   f.trace.capture_len == (blocked ? 4U : 7U) && f.capture[f.trace.capture_len - 1] == 0x71 &&
                   (blocked || f.capture[0] == 0x52),
               "carrier Abort lost eligible sibling data or duplicated the delivered prefix");
    fixtureTeardown(&f);
}

/* Release a full 2 MiB carrier event into a fresh dispatch pass. Its own
 * cost consumes the pass even when half the input belongs to an unknown
 * CID. The child decision gets a turn before the first delivery attempt. */
static void pqYieldBeforeAttempt(pq_fixture_t *f)
{
    const size_t total = 2U * kTunnelPayloadHandoffBytes;
    sbuf_t      *buf   = bufferpoolGetBestFit(f->env.pool, total, 16);
    sbufSetLength(buf, total);
    uint8_t *raw = sbufGetMutablePtr(buf);
    size_t   off =
        appendInputFrame(raw, 0, kTestChildCid, kMuxFlagData, kMuxMaxDataFrameLength, (uint8_t) pqLargeRecords);
    off = appendInputFrame(raw, off, UINT32_MAX, kMuxFlagData, total - off - kMuxFrameLength, 0);
    twfRequire(off == total, "invalid carrier pass geometry");
    if (kReceiveUp)
        tunnelBlockUpstreamPayload(f->mux, f->parent_l);
    else
        tunnelBlockDownstreamPayload(f->mux, f->parent_l);
    pqReceive(f->mux, f->parent_l, buf);
    twfRequire(linePayloadParked(f->parent_l, kReceiveUp), "carrier input did not wait for its own gate");
    if (kReceiveUp)
        tunnelUnblockUpstreamPayload(f->mux, f->parent_l);
    else
        tunnelUnblockDownstreamPayload(f->mux, f->parent_l);
}

static void caseFreshHandoffAfterYield(void)
{
    twfSetCase("two healthy cross-line handoffs each get a first attempt before FlowPause");
    pq_fixture_t f;
    pqSetup(&f);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pqLargeRecords                                                        = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqObserveLargeRecord;
#else
    f.next->fnPayloadU = pqObserveLargeRecord;
#endif
    for (unsigned i = 0; i < 2; ++i)
    {
        pqYieldBeforeAttempt(&f);
        twfRequire(frameQueued(f.child_l) == 1 && frameCost(f.child_l).bytes == kMuxMaxDataFrameLength &&
                       linePayloadAttempts(f.child_l, kReceiveUp) == i && pqLargeRecords == i,
                   "the carrier did not use a whole worker pass before the child attempt");
        muxTestSettle();
        twfRequire(! pqDeliveries && ! frameQueued(f.child_l) && pqLargeRecords == i + 1,
                   "a healthy new high crossing emitted a transient wire control");
    }
    fixtureTeardown(&f);
}

static void casePauseDuringCarrierHandoff(void)
{
    twfSetCase("a stalled carrier keeps accepting writer input below high water");
    pq_fixture_t f;
    pqSetup(&f);
    pq_state_t *parent                                                    = lineGetState(f.parent_l, f.mux);
    line_t     *writer                                                    = pqSibling(&f, parent, 100);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pqLargeRecords                                                        = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqObserveLargeRecord;
#else
    f.next->fnPayloadU = pqObserveLargeRecord;
#endif
    pqYieldBeforeAttempt(&f);
    pqSend(f.mux, writer, makePatternPayload(&f, 1));
    twfRequire(tunnelPayloadPending(f.parent_l, ! kReceiveUp) && ! pqDeliveries && ! pqPauses,
               "a healthy queued write acquired pressure before its first attempt");
    if (kReceiveUp)
        tunnelBlockDownstreamPayload(f.prev, f.parent_l);
    else
        tunnelBlockUpstreamPayload(f.next, f.parent_l);
    pqParentPause(&f);
    muxTestSettle();
    twfRequire(linePayloadParked(f.parent_l, ! kReceiveUp) && pqOutput(&f)->transport_paused && pqLargeRecords == 1 &&
                   ! pqPauses && ! pqResumes && ! pqDeliveries,
               "a parked delivery paused the writer or blocked the other direction");
    const size_t charge          = 512;
    sbuf_t      *second          = pqChargedBuffer(charge);
    sbufGetMutablePtr(second)[0] = patternByte(1);
    pqSend(f.mux, writer, second);
    muxTestSettle();
    twfRequire(bufferqueueGetCharge(&pqOutput(&f)->pending) == charge && ! pqPauses && ! pqDeliveries &&
                   lineQueuedPayloadCount(f.parent_l, ! kReceiveUp) == 1,
               "the next write bypassed the carrier hold or stayed behind a premature writer gate");
    pqReleaseParent(&f);
    sbuf_t *third               = pqChargedBuffer(charge);
    sbufGetMutablePtr(third)[0] = patternByte(2);
    pqSend(f.mux, writer, third);
    muxTestSettle();
    twfRequire(bufferqueueGetCharge(&pqOutput(&f)->pending) == 2 * charge && ! pqPauses && ! pqResumes &&
                   ! pqDeliveries && lineQueuedPayloadCount(f.parent_l, ! kReceiveUp) == 1,
               "transport Resume bypassed the delivery gate or stopped the writer");
    if (kReceiveUp)
        tunnelUnblockDownstreamPayload(f.prev, f.parent_l);
    else
        tunnelUnblockUpstreamPayload(f.next, f.parent_l);
    muxTestSettle();
    frame_view_t frames[3];
    twfRequire(pqDeliveries == 3 && ! pqPauses && ! pqResumes && ! tunnelPayloadPending(f.parent_l, ! kReceiveUp) &&
                   ! bufferqueueGetCharge(&pqOutput(&f)->pending) &&
                   parseFrames(f.capture, f.trace.capture_len, frames, 3) == 3,
               "carrier recovery left output queued or signaled a writer below high water");
    for (unsigned i = 0; i < 3; ++i)
        twfRequire(frames[i].flags == kMuxFlagData && frames[i].cid == 100 && frames[i].length == 1 &&
                       frames[i].data[0] == patternByte(i),
                   "the parked carrier handoff and subsequent writes lost their order");
    fixtureTeardown(&f);
}

static void runDeliveryCases(void)
{
    caseFreshHandoffAfterYield();
    casePauseDuringCarrierHandoff();
    caseLostPartialFrame(true);
    caseLostPartialFrame(false);
    casePeerCloseBatch(false);
    casePeerCloseBatch(true);
    caseLargeDetachedTransfer(false, false);
    caseLargeDetachedTransfer(true, false);
    caseLargeDetachedTransfer(false, true);
    caseSkewedArrival();
    caseUnlimitedAndTiny(true);
    caseUnlimitedAndTiny(false);
    for (unsigned flags = 0; flags < 8; ++flags)
        caseArrivalBudget((flags & 4) != 0, (flags & 2) != 0, (flags & 1) != 0);
}
