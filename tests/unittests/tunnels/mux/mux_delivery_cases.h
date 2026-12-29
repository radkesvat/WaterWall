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

static size_t pqSiblingBytes, pqAdmittedBytes;
static input_result_t pqAdmissionSink(tunnel_t *receiver, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard receiver;
    if (line == pqFixture->child_l)
    {
        const size_t  expected = pqAdmittedBytes ? 4097 : 1;
        const uint8_t value    = pqAdmittedBytes ? 0x55 : 0x33;
        twfRequire(sbufGetLength(buf) == expected && *sbufGetRawPtr(buf) == value &&
                       sbufGetRawPtr(buf)[expected - 1] == value,
                   "the grant and following Data lost order or content");
        pqAdmittedBytes += expected;
    }
    else
    {
        twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 0x71,
                   "a failed arrival displaced its writable sibling");
        ++pqSiblingBytes;
    }
    lineReuseBuffer(line, buf);
    return kInputReady;
}

/* Use repeatable transport notifications for the shared control reserve.
 * Dispatch from the carrier so the child's events queue in either role. */
static struct
{
    tunnel_t *receiver;
    line_t   *child;
    size_t    count;
    unsigned  delivered;
} pqControls;

static void pqCountEst(tunnel_t *receiver, line_t *line)
{
    discard receiver;
    discard line;
    ++pqControls.delivered;
}

static void pqCarrierEst(tunnel_t *receiver, line_t *carrier)
{
    twfRequire(carrier == pqFixture->parent_l && receiver == pqParentSink(pqFixture), "wrong carrier Est");
    for (size_t i = 0; i < pqControls.count; ++i)
        tunnelDownstreamEst(pqControls.receiver, pqControls.child);
}

static void pqQueueEst(pq_fixture_t *f, tunnel_t *receiver, line_t *child, size_t count)
{
    pqControls.receiver     = receiver;
    pqControls.child        = child;
    pqControls.count        = count;
    receiver->fnEstD        = pqCountEst;
    pqParentSink(f)->fnEstD = pqCarrierEst;
    tunnelDownstreamEst(pqParentSink(f), f->parent_l);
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
    const size_t target            = cost + splitCost(f.env.pool, 4097);
    const size_t sibling_cost      = splitCost(f.env.pool, 1);
    const size_t aggregate         = target + 2 * medium;
    setReceiveLimits(parent, &ts->limits, ts->limits.child_buffer_limit, (uint32_t) (aggregate - parent_limit));
    if (node_budget)
        pqBudgetFixtureParent(&f, 1);
    buffer_budget_t *budget = &parent->parent_state->receive->budget;
    twfRequire(lineTryRebindBudget(f.mux, f.child_l, kReceiveUp, budget, target - child_limit),
               "failed to set the arrival's independent WW ceiling");
    pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
    for (unsigned i = 0; i < 2; ++i)
        twfRequire(queueDecoded(lineGetState(older, f.mux), makePatternPayload(&f, 4097)),
                   "failed to retain the larger older stream");
    twfRequire(frameCost(older).charge == 2 * medium && frameCost(older).charge > target,
               "the older stream needs to hold more than the tested child");
    frameBlock(&f, f.child_l);
    pqParentSink(&f)->pqPayloadSlot    = pqSink;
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
    pqSiblingBytes = pqAdmittedBytes = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqAdmissionSink;
#else
    f.next->fnPayloadU = pqAdmissionSink;
#endif
    wloopEnterOperation();
    pqReceiveBytes(&f, input, (uint32_t) count);
    twfRequire(f.child_l->aborting == fail && ! grant.commits && ! grant.settlements &&
                   frameCost(f.child_l).charge == (fail ? cost : target) && frameCost(older).charge == 2 * medium &&
                   frameCost(sibling).charge == (fail ? sibling_cost : 0) &&
                   bufferbudgetGetUsage(budget).charge == (fail ? 2 * medium + cost + sibling_cost : aggregate),
               "refusal charged a prefix, dropped existing grants early or displaced a sibling");
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    if (! fail)
    {
        twfRequire(frameQueued(f.child_l) == 2 && frameCost(f.child_l).charge == target &&
                       bufferbudgetGetUsage(budget).charge == aggregate,
                   "an exact fit at both receive limits was rejected");
        // The child's two records fill both ceilings. The source must still
        // see two Est events and then ordered Finish without borrowing Mux space.
        wloopEnterOperation();
        pqControls.delivered = 0;
        pqQueueEst(&f, pqSource(&f), f.child_l, 2);
        twfRequire(f.child_l->backlog_count == 4 && ! f.child_l->aborting && ! pqControls.delivered &&
                       frameCost(f.child_l).charge == target && bufferbudgetGetUsage(budget).charge == aggregate,
                   "queued Est spent the last byte of a full receive binding");
        wloopLeaveOperation(f.env.loop);
        muxTestSettle();
        uint8_t close[kMuxFrameLength];
        writeFrameHeader(close, 0, kMuxFlagClose, kTestChildCid);
        pqReceiveBytes(&f, close, sizeof(close));
        muxTestSettle();
        twfRequire(! pqDeliveries && pqControls.delivered == 2 && f.child_l->backlog_count == 3 &&
                       ! lineTunnelIsAttached(f.child_l, f.mux) && ! grant.commits && ! grant.settlements &&
                       frameCost(f.child_l).charge == target && bufferbudgetGetUsage(budget).charge == aggregate,
                   "the ordered close echoed peer Close, spent receive capacity or canceled a live grant");
        frameUnblock(&f, f.child_l);
        muxTestSettle();
    }
    else
    {
        frame_view_t control;
        twfRequire(pqSiblingBytes == 1 && pqDeliveries == 1 &&
                       parseFrames(f.capture, f.trace.capture_len, &control, 1) == 1 &&
                       control.flags == kMuxFlagClose && control.cid == kTestChildCid,
                   "arrival overflow failed to signal its own CID once or stranded the same-read sibling");
    }
    twfRequire(
        ! lineIsAlive(f.child_l) && f.child_l->aborting == fail && grant.commits == (unsigned) ! fail &&
            grant.settlements == 1 && grant.delivered == ! fail && admitted && pqAdmittedBytes == (fail ? 0U : 4098U) &&
            f.trace.next_finish + f.trace.prev_finish == (unsigned) ! fail && lineIsAlive(older) &&
            lineIsAlive(sibling) && parent->children_count == 2 && bufferbudgetGetUsage(budget).charge == 2 * medium,
        "the queued grant, Data and ordered Finish did not settle once on the selected child");
    if (node_budget)
        twfRequire(atomicLoadU64Relaxed(&ts->memory_budget.used) == ts->memory_budget.parent_charge,
                   "attached child admission debited the reserved parent twice");
    fixtureTeardown(&f);
}

static void caseChildControlLimit(bool overflow_control)
{
    twfSetCase("a full Mux direction and its WW control reserve fail only the child that overflows");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts             = tunnelGetState(f.mux);
    pq_state_t  *parent         = lineGetState(f.parent_l, f.mux);
    pq_state_t  *child          = lineGetState(f.child_l, f.mux);
    child->open_frame_submitted = true;
    line_t      *sibling        = pqSibling(&f, parent, 100);
    const size_t cost           = decodedCost(f.env.pool, 1);
    setReceiveLimits(parent, &ts->limits, (uint32_t) cost, (uint32_t) (2 * cost));
    pqBudgetFixtureParent(&f, 1);
    twfRequire(queueDecoded(child, decodedInput(f.env.pool, 1)) &&
                   queueDecoded(lineGetState(sibling, f.mux), decodedInput(f.env.pool, 1)),
               "failed to fill the parent with two independent receive directions");
    const size_t controls = kLineControlReserve / tunnelQueuedEventSize();
    wloopEnterOperation();
    pqControls.delivered = 0;
    pqQueueEst(&f, pqSource(&f), f.child_l, overflow_control ? controls : 1U);
    pqQueueEst(&f, pqSource(&f), sibling, 2);
    twfRequire(f.child_l->backlog_count == 1 + (overflow_control ? controls : 1U) && ! f.child_l->aborting &&
                   sibling->backlog_count == 3 && ! sibling->aborting && frameCost(f.child_l).charge == cost &&
                   muxChildQueueUsage(parent->parent_state).charge == 2 * cost,
               "one child borrowed parent capacity or depleted another child's control reserve");
    if (overflow_control)
        pqQueueEst(&f, pqSource(&f), f.child_l, 1);
    else
        twfRequire(! queueDecoded(child, decodedInput(f.env.pool, 0)),
                   "an empty Payload borrowed the free control allowance");
    twfRequire(f.child_l->aborting && ! sibling->aborting && ! f.parent_l->aborting,
               "the first excess control or Payload failed the wrong line");
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! frameCost(f.child_l).charge && lineIsAlive(sibling) &&
                   pqControls.delivered == 2 && parent->children_count == 1 &&
                   muxChildQueueUsage(parent->parent_state).charge == cost &&
                   atomicLoadU64Relaxed(&ts->memory_budget.used) == ts->memory_budget.parent_charge,
               "a canceled control ran or sibling delivery lost its reservation");
    frameUnblock(&f, sibling);
    muxTestSettle();
    twfRequire(pqChildDeliveries(&f) == 1 && ! muxChildQueueUsage(parent->parent_state).charge,
               "the surviving sibling failed to drain");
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
    const size_t   cost         = splitCost(f.env.pool, length);
    setReceiveLimits(parent, &ts->limits, (uint32_t) (2 * cost - 1), 0);
    pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
    frameBlock(&f, f.child_l);
    pqParentSink(&f)->pqPayloadSlot = pqSink;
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
    pqParentSink(&f)->pqPayloadSlot                                       = frameConsumeControl;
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
    const size_t   cost     = splitCost(f.env.pool, 11);
    const uint64_t deadline = f.child_l->close_deadline_ms;
    twfRequire(deadline && ! lineTunnelIsAttached(f.child_l, f.mux) &&
                   ! muxFindChildByConnectionId(parent, kTestChildCid) && lineIsAlive(sibling) &&
                   parent->children_count == 1 && ! pqHeld(sibling) && ! pqDeliveries && pqChildDeliveries(&f) == 1 &&
                   f.trace.capture_len == 17 && frameQueued(f.child_l) == 1 && frameCost(f.child_l).bytes == 11 &&
                   frameCost(f.child_l).charge == cost && muxChildQueueUsage(parent->parent_state).charge == cost,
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
static input_result_t pqObserveLargeRecord(tunnel_t *receiver, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard receiver;
    twfRequire(sbufGetLength(buf) == kMuxMaxDataFrameLength && sbufGetRawPtr(buf)[0] == pqLargeRecords &&
                   sbufGetRawPtr(buf)[kMuxMaxDataFrameLength - 1] == pqLargeRecords,
               "detachment changed a retained 1 MiB record");
    ++pqLargeRecords;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void caseDetachedFinishOnly(void)
{
    twfSetCase("a retired CID can leave only an uncharged WW Finish across parent loss");
    pq_fixture_t f;
    pqSetup(&f);
    pqBudgetFixtureParent(&f, 1);
    pq_tstate_t           *ts                = tunnelGetState(f.mux);
    mux_reactive_worker_t *worker            = &ts->worker_states[0].reactive;
    pq_state_t            *child             = lineGetState(f.child_l, f.mux);
    child->open_frame_submitted              = true;
    ts->limits.child_buffer_resume_threshold = 0;
    pqLargeRecords                           = 0;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqObserveLargeRecord;
#else
    f.next->fnPayloadU = pqObserveLargeRecord;
#endif
    // Exactly one byte quantum leaves the following Finish on the ready line.
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *buf = decodedInput(f.env.pool, kMuxMaxDataFrameLength);
        memorySet(sbufGetMutablePtr(buf), (uint8_t) i, kMuxMaxDataFrameLength);
        twfRequire(queueDecoded(child, buf), "failed to stage the final handoffs");
    }
    uint8_t close[kMuxFrameLength];
    writeFrameHeader(close, 0, kMuxFlagClose, kTestChildCid);
    pqReceiveBytes(&f, close, sizeof(close));
    muxTestSettle();
    frameUnblock(&f, f.child_l);
    twfRequire(pqLargeRecords == 2 && f.child_l->backlog_count == 1 && ! frameCost(f.child_l).charge &&
                   ! lineTunnelIsAttached(f.child_l, f.mux) && ! f.trace.next_finish && ! f.trace.prev_finish,
               "the yield failed to isolate the pending Finish");
    pqLoseFixtureParent(&f, f.parent_l);
    twfRequire(! lineIsAlive(f.parent_l) && lineIsAlive(f.child_l) && worker->bindings == 1 &&
                   worker->detached_count == 1 && ! worker->blocked_count && ! worker->blocked_charge &&
                   ! bufferbudgetGetUsage(&worker->detached).charge && ! atomicLoadU64Relaxed(&ts->memory_budget.used),
               "a control-only binding retained a Mux reservation or retired before its last handoff");
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! f.child_l->aborting && ! worker->bindings && ! worker->detached_count &&
                   f.trace.next_finish + f.trace.prev_finish == 1,
               "the detached Finish failed to retire its binding exactly once");
    fixtureTeardown(&f);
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
                   worker->blocked_charge == (refuse ? 0 : charge) &&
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
    pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
    pqStartStreamingChild(&f);
    pq_state_t *parent                                                    = lineGetState(f.parent_l, f.mux);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pqBudgetFixtureParent(&f, 1);
    line_t *sibling = pqSibling(&f, parent, 100);
    frameBlock(&f, sibling);
    uint8_t input[2 * kMuxFrameLength + 4 + 8];
    size_t  off = appendInputFrame(input, 0, 100, kMuxFlagData, 4, 0x71);
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagData, 8, 0x52);
    // Hold the receiver only after Mux has streamed the prefix.
    wloopEnterOperation();
    pqReceiveBytes(&f, input, (uint32_t) off - 5);
    if (blocked)
        frameBlock(&f, f.child_l);
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    twfRequire(parent->parent_state->reading_frame && parent->parent_state->read_remaining == 5 &&
                   frameQueued(f.child_l) == (size_t) blocked && frameQueued(sibling) == 1 &&
                   pqChildDeliveries(&f) == (unsigned) ! blocked,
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
        tunnelHoldUpstreamInput(f->mux, f->parent_l);
    else
        tunnelHoldDownstreamInput(f->mux, f->parent_l);
    pqReceive(f->mux, f->parent_l, buf);
    twfRequire(linePayloadParked(f->parent_l, kReceiveUp), "carrier input did not wait for its own gate");
    if (kReceiveUp)
        tunnelReleaseUpstreamInput(f->mux, f->parent_l);
    else
        tunnelReleaseDownstreamInput(f->mux, f->parent_l);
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

static void releaseAfterWirePause(tunnel_t *receiver, line_t *line)
{
    twfRequire(tunnelNotified(receiver, line, kReceiveUp, kNotifyTurn), "receiver did not get its turn");
    pq_fixture_t *f     = pqFixture;
    pq_state_t   *child = lineGetState(f->child_l, f->mux);
    twfRequire(child->flow_paused_sent, "receiver release did not follow the threshold decision");
    tunnelReleaseInput(pqSource(f), f->child_l, kReceiveUp);
}

static input_result_t holdDuringWireDecision(tunnel_t *receiver, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 0x31, "wrong threshold handoff");
    lineReuseBuffer(line, buf);
    // The threshold decision precedes this release. The advisory hold
    // wakes the ordinary consumer decision behind both of them.
    receiver->onProtocolProgress = releaseAfterWirePause;
    twfRequire(tunnelRequestTurn(receiver, line, kReceiveUp, false), "could not schedule receiver release");
    tunnelHoldPressure(receiver, line, kReceiveUp);
    return kInputReady;
}

static void caseReleaseAfterWirePause(void)
{
    twfSetCase("a threshold decision observing a brief hold still owes FlowResume");
    pq_fixture_t f;
    pqSetup(&f);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted         = true;
    ((pq_tstate_t *) tunnelGetState(f.mux))->limits.child_buffer_resume_threshold = 1;
    if (kReceiveUp)
        f.next->fnPayloadU = holdDuringWireDecision;
    else
        f.prev->fnPayloadD = holdDuringWireDecision;
    uint8_t input[kMuxFrameLength + 1];
    appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 0x31);
    pqReceiveBytes(&f, input, sizeof(input));
    muxTestSettle();
    frame_view_t frames[2];
    twfRequire(! tunnelConsumerPaused(f.mux, f.child_l, kReceiveUp) && ! frameQueued(f.child_l),
               "receiver retained input after the final handoff");
    twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, 2) == 2 && frames[0].flags == kMuxFlagFlowPause &&
                   frames[0].cid == kTestChildCid && frames[1].flags == kMuxFlagFlowResume &&
                   frames[1].cid == kTestChildCid,
               "an idle CID did not receive its matching FlowResume");
    fixtureTeardown(&f);
}

static void caseLateCarrierPressure(void)
{
    twfSetCase("a late carrier Pause permits one scheduled frame before Mux checks pressure again");
    pq_fixture_t f;
    pqSetup(&f);
    ((pq_state_t *) lineGetState(f.child_l, f.mux))->open_frame_submitted = true;
    pqParentSink(&f)->pqPayloadSlot                                       = pqCapture;
    wloopEnterOperation();
    pqSend(f.mux, f.child_l, makePatternPayload(&f, 1));
    pqSend(f.mux, f.child_l, pqChargedBuffer(512));
    twfRequire(lineQueuedPayloadCount(f.parent_l, ! kReceiveUp) == 2 && ! f.trace.capture_len,
               "the carrier needs two complete frames waiting for dispatch");
    pqParentPause(&f);
    wloopLeaveOperation(f.env.loop);
    muxTestSettle();
    frame_view_t frames[2];
    twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, 2) == 1 && frames[0].flags == kMuxFlagData &&
                   frames[0].cid == kTestChildCid && frames[0].length == 1 && frames[0].data[0] == patternByte(0) &&
                   tunnelReceiverPayloadPending(f.mux, f.parent_l, ! kReceiveUp) &&
                   linePayloadParked(f.parent_l, ! kReceiveUp) && muxOutputCharge(pqOutput(&f)) == pqFrameCharge(512),
               "late pressure stopped the scheduled frame or let the next frame through");
    pqReleaseParent(&f);
    twfRequire(parseFrames(f.capture, f.trace.capture_len, frames, 2) == 2 && frames[1].flags == kMuxFlagData &&
                   frames[1].cid == kTestChildCid && frames[1].length == 1 && frames[1].data[0] == 17 &&
                   ! muxOutputCharge(pqOutput(&f)),
               "carrier Resume lost or duplicated the second frame");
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
    twfRequire(tunnelPayloadPending(f.parent_l, ! kReceiveUp) && ! pqDeliveries && ! pqHeld(writer),
               "a healthy queued write acquired pressure before its first attempt");
    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, pqParentSink(&f), f.parent_l, ! kReceiveUp);
    tunnelHoldPressure(f.relay, f.parent_l, ! kReceiveUp);
    muxTestSettle();
    twfRequire(linePayloadParked(f.parent_l, ! kReceiveUp) && tunnelConsumerPaused(f.mux, f.parent_l, ! kReceiveUp) &&
                   pqLargeRecords == 1 && ! pqHeld(writer) && ! pqDeliveries,
               "a parked delivery paused the writer or blocked the other direction");
    const size_t first           = muxOutputCharge(pqOutput(&f));
    const size_t charge          = pqFrameCharge(512);
    sbuf_t      *second          = pqChargedBuffer(charge);
    sbufGetMutablePtr(second)[0] = patternByte(1);
    pqSend(f.mux, writer, second);
    muxTestSettle();
    twfRequire(muxOutputCharge(pqOutput(&f)) == first + charge && ! pqHeld(writer) && ! pqDeliveries &&
                   lineQueuedPayloadCount(f.parent_l, ! kReceiveUp) == 2,
               "the next write bypassed the carrier hold or stayed behind a premature writer gate");
    tunnelReleaseInput(f.relay, f.parent_l, ! kReceiveUp);
    muxTestSettle();
    sbuf_t *third               = pqChargedBuffer(charge);
    sbufGetMutablePtr(third)[0] = patternByte(2);
    pqSend(f.mux, writer, third);
    muxTestSettle();
    twfRequire(muxOutputCharge(pqOutput(&f)) == first + 2 * charge && ! pqHeld(writer) && ! pqDeliveries &&
                   lineQueuedPayloadCount(f.parent_l, ! kReceiveUp) == 3 && linePayloadParked(f.parent_l, ! kReceiveUp),
               "carrier release bypassed a parked delivery or stopped the writer");
    twfReleasePayload(&gate);
    muxTestSettle();
    frame_view_t frames[3];
    twfRequire(pqDeliveries == 3 && ! pqHeld(writer) && ! tunnelPayloadPending(f.parent_l, ! kReceiveUp) &&
                   ! tunnelConsumerPaused(f.mux, f.parent_l, ! kReceiveUp) && ! muxOutputCharge(pqOutput(&f)) &&
                   parseFrames(f.capture, f.trace.capture_len, frames, 3) == 3,
               "carrier recovery left output queued or signaled a writer below high water");
    for (unsigned i = 0; i < 3; ++i)
        twfRequire(frames[i].flags == kMuxFlagData && frames[i].cid == 100 && frames[i].length == 1 &&
                       frames[i].data[0] == patternByte(i),
                   "the parked carrier handoff and subsequent writes lost their order");
    fixtureTeardown(&f);
}

static unsigned       pqHeaderCompletions;
static input_result_t pqReadSplitHeader(tunnel_t *receiver, line_t *line, input_t *input)
{
    discard receiver;
    twfRequire(line == pqFixture->child_l, "misdirected child header");
    stream_input_t *stream = inputStream(input);
    twfRequire(stream && ! inputIsRetry(input), "queued child was not a fresh stream delivery");
    const size_t count = streamAvailable(stream);
    twfRequire(count == 1 || count == 2, "wrong decoded stream length");
    const uint8_t *header = streamPeek(stream, count);
    twfRequire(header && header[0] == 0x41, "lost the first header byte");
    if (count == 2)
    {
        twfRequire(header[1] == 0x42, "wrong second header byte");
        streamConsume(stream, 2);
        ++pqHeaderCompletions;
    }
    return kInputReady;
}

static void caseRetainedChildHeader(uint32_t threshold, bool detach)
{
    twfSetCase("a split header costs receive capacity without stopping the remaining child bytes");
    pq_fixture_t f;
    pqSetup(&f);
    pqBudgetFixtureParent(&f, 1);
    pq_tstate_t *settings                          = tunnelGetState(f.mux);
    settings->limits.child_buffer_resume_threshold = threshold;
    pq_state_t *child                              = lineGetState(f.child_l, f.mux);
    child->open_frame_submitted                    = true;
    pq_state_t *parent                             = child->parent;
    if (kReceiveUp)
        f.next->fnPayloadU = pqReadSplitHeader;
    else
        f.prev->fnPayloadD = pqReadSplitHeader;
    pqHeaderCompletions = 0;
    uint8_t frame[kMuxFrameLength + 1];
    appendInputFrame(frame, 0, kTestChildCid, kMuxFlagData, 1, 0x41);
    pqReceiveBytes(&f, frame, sizeof(frame));
    muxTestSettle();
    const buffer_budget_cost_t retained = lineInputCost(f.child_l, kReceiveUp);
    twfRequire(retained.bytes == 1 && retained.charge > tunnelInputSegmentSize() &&
                   muxChildQueueUsage(parent->parent_state).charge == retained.charge && ! frameQueued(f.child_l) &&
                   ! frameCost(f.child_l).bytes && ! child->flow_paused_sent && ! pqDeliveries && ! pqHeaderCompletions,
               "a delivered prefix stopped its peer or escaped the hard receive charge");

    if (detach)
        frameBlock(&f, f.child_l);
    frame[kMuxFrameLength] = 0x42;
    pqReceiveBytes(&f, frame, sizeof(frame));
    muxTestSettle();
    if (detach)
    {
        const size_t combined = retained.charge + frameCost(f.child_l).charge;
        twfRequire(frameQueued(f.child_l) == 1 && lineInputCost(f.child_l, kReceiveUp).charge == combined,
                   "queued and retained input were not both charged");
        pqLoseFixtureParent(&f, f.parent_l);
        muxTestSettle();
        const mux_reactive_worker_t *worker = &settings->worker_states[0].reactive;
        twfRequire(! lineIsAlive(f.parent_l) && lineIsAlive(f.child_l) && worker->blocked_count == 1 &&
                       worker->blocked_charge == combined &&
                       atomicLoadU64Relaxed(&settings->memory_budget.used) == combined,
                   "detachment dropped the prefix charge or lost its pending suffix");
        frameUnblock(&f, f.child_l);
        muxTestSettle();
        twfRequire(! lineIsAlive(f.child_l) && ! f.child_l->aborting && ! worker->blocked_count &&
                       ! worker->blocked_charge && ! atomicLoadU64Relaxed(&settings->memory_budget.used),
                   "detached delivery leaked the retained prefix or failed ordered Finish");
    }
    else
        twfRequire(! pqDeliveries && ! child->flow_paused_sent && ! muxChildQueueUsage(parent->parent_state).charge,
                   "wire flow or accounting changed after completing a split header");
    twfRequire(pqHeaderCompletions == 1 && ! lineInputCost(f.child_l, kReceiveUp).charge,
               "replay repeated the header or retained its allocation");
    fixtureTeardown(&f);
}

static void runDeliveryCases(void)
{
    caseRetainedChildHeader(1, false);
    caseRetainedChildHeader(0, false);
    caseRetainedChildHeader(1, true);
    caseRetainedChildHeader(0, true);
    caseChildControlLimit(false);
    caseChildControlLimit(true);
    caseDetachedFinishOnly();
    caseFreshHandoffAfterYield();
    caseReleaseAfterWirePause();
    caseLateCarrierPressure();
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
