/*
 * Covers: mux bounded retention cases; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 */
/* Shared real-callback coverage for bounded complete-frame pipe retention. */
#pragma once

#if WW_HAVE_SPLICE
static line_t  *pqRetentionSibling;
static uint32_t pqRetentionChildDeliveries;
static int      pqRetentionPipes[48];

static void pqCheckOutputCharge(pq_fixture_t *f)
{
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(f->parent_l->directions[! kReceiveUp].budget);
    twfRequire(usage.bytes == muxOutputBytes(pqOutput(f)) && usage.charge == muxOutputCharge(pqOutput(f)),
               "carrier budget diverged from queued output");
}

static void pqCheckQueueCharges(void)
{
    pq_fixture_t   *f          = pqFixture;
    pq_state_t     *parent     = lineGetState(f->parent_l, f->mux);
    const buffer_budget_cost_t child         = frameCost(f->child_l);
    const buffer_budget_cost_t sibling       = frameCost(pqRetentionSibling);
    pqCheckOutputCharge(f);
    buffer_budget_t           *budget = &parent->parent_state->receive->budget;
    const buffer_budget_cost_t usage  = bufferbudgetGetUsage(budget);
    twfRequire(f->child_l->directions[kReceiveUp].budget == budget &&
                   pqRetentionSibling->directions[kReceiveUp].budget == budget &&
                   usage.bytes == child.bytes + sibling.bytes && usage.charge == child.charge + sibling.charge,
               "shared receive or independent output charge changed at settlement");
}

static input_result_t pqRetentionChildSink(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    pqCheckQueueCharges();
    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    twfRequire(sbufGetLength(buf) == 1 && *(const uint8_t *) sbufGetRawPtr(buf) == patternByte(0),
               "retained child delivery lost its frame bytes");
    ++pqRetentionChildDeliveries;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static input_result_t pqRetentionParentSink(tunnel_t *t, line_t *l, input_t *incoming)
{
    pqCheckQueueCharges();
    if (inputLength(incoming) == kMuxFrameLength)
        return frameConsumeControl(t, l, incoming);
    sbuf_t *buf = inputTake(incoming);
    twfRequire(pqDeliveries < ARRAY_SIZE(pqRetentionPipes) && sbufIsSplice(buf) &&
                   sbufSpliceMetadata(buf).pipefd[0] == pqRetentionPipes[pqDeliveries],
               "a retained writer changed or reordered its private pipe");
    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    pqObserveCarrier(t, l, buf);
    return kInputReady;
}

static void caseIndependentSpliceRetention(void)
{
    twfSetCase("more than 64 pipes and 8 MiB nominal capacity remain retained under local budgets");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pq_state_t  *parent             = lineGetState(f.parent_l, f.mux);
    pq_state_t  *child              = lineGetState(f.child_l, f.mux);
    pqRetentionSibling              = pqSibling(&f, parent, 100);
    pq_state_t *sibling             = lineGetState(pqRetentionSibling, f.mux);
    pqRetentionChildDeliveries      = 0;
    pqParentSink(&f)->pqPayloadSlot = pqRetentionParentSink;
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqRetentionChildSink;
#else
    f.next->fnPayloadU = pqRetentionChildSink;
#endif
    pqParentPause(&f);
    size_t   kernel_capacity = 0;
    unsigned children        = 0;
    for (unsigned i = 0; i < 3 * ARRAY_SIZE(pqRetentionPipes); ++i)
    {
        sbuf_t *input = pqIndependentSpliceByte(&f, patternByte(0), 65536);
        kernel_capacity += sbufSpliceMetadata(input).pipe_capacity;
        if (i % 3 == 0)
        {
            // Independent writers share the same retained output budget.
            line_t *writer = pqSibling(&f, parent, 200 + i);
            pqRetentionPipes[i / 3] = sbufSpliceMetadata(input).pipefd[0];
            const size_t cost       = sbufGetQueueCharge(input) + tunnelQueuedEventSize();
            const size_t before = muxOutputCharge(pqOutput(&f));
            pqSend(f.mux, writer, input);
            twfRequire(muxOutputCharge(pqOutput(&f)) == before + cost,
                       "a retained writer lost its record or pipe charge");
        }
        else
        {
            pq_state_t  *target    = i % 3 == 1 ? child : sibling;
            const size_t projected = frameCost(target->l).charge + sbufGetQueueCharge(input) + tunnelQueuedEventSize();
            twfRequire(queueDecoded(target, input) && frameCost(target->l).charge == projected,
                       "local admission refused a pipe or lost its event charge");
            ++children;
        }
        twfRequire(! pqMaterializedBodyBytes, "other retained pipes forced ordinary conversion");
        pqCheckQueueCharges();
    }
    if (kernel_capacity <= 8U * 1024U * 1024U)
        fprintf(stderr,
                "SKIP: host granted only %zu bytes nominal pipe capacity; >8 MiB coverage unavailable\n",
                kernel_capacity);
    pqParentResume(&f);
    muxTestSettle();
    pqUnblockDecodedChild(&f);
    frameUnblock(&f, pqRetentionSibling);
    muxTestSettle();
    twfRequire(pqRetentionChildDeliveries == children && pqDeliveries == ARRAY_SIZE(pqRetentionPipes) &&
                   muxOutputCharge(pqOutput(&f)) == 0,
               "independent retention drain lost data");
    pqCheckQueueCharges();
    pqRetentionSibling = NULL;
    fixtureTeardown(&f);
}

static input_result_t pqSettledParentSink(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    pqCheckOutputCharge(pqFixture);
    const mux_parent_output_t *output = pqOutput(pqFixture);
    // Only the producer's trailing Close can still be queued on the first pop.
    twfRequire((! muxOutputCount(output) && ! muxOutputCharge(output)) ||
                   (! pqDeliveries && muxOutputCount(output) == 1 && muxOutputBytes(output) == kMuxFrameLength),
               "pop did not settle output charge before callback");
    pqObserveSplice(t, l, buf);
    return kInputReady;
}

static void caseQueuedSpliceOutlivesChild(void)
{
    twfSetCase("closing the producer does not release its parent's queued capacity charge");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pqParentSink(&f)->pqPayloadSlot = pqSettledParentSink;
    pqParentPause(&f);

    sbuf_t *input     = pqSplicePattern(&f, 32);
    pqExpectedPipe    = sbufSpliceMetadata(input).pipefd[0];
    const size_t cost = sbufGetQueueCharge(input) + tunnelQueuedEventSize();
    pqSend(f.mux, f.child_l, input);
    lineRef(f.child_l);
    pqFinish(f.mux, f.child_l);
    twfRequireLineStateZeroed(f.child_l, f.mux, "producer Finish retained its child state");
    twfRequire(muxOutputCount(pqOutput(&f)) == 2 && muxOutputCharge(pqOutput(&f)) > cost &&
                   pqMaterializedBodyBytes == 0 && pqDeliveries == 0,
               "child close released parent-owned queue charge or consumed queued output");
#ifndef MUX_OUTPUT_CLIENT
    twfRequire(! lineIsAlive(f.child_l), "server Finish left an owned child alive");
#endif
    lineUnref(f.child_l);
#ifndef MUX_OUTPUT_CLIENT
    f.child_l = NULL;
#endif
    pqParentResume(&f);
    muxTestSettle();
    twfRequire(pqSpliceParentDeliveries == 1 && muxOutputCharge(pqOutput(&f)) == 0,
               "parent backlog failed to settle after its originating child closed");
    frame_view_t   frames[3];
    const unsigned n = parseFrames(f.capture, f.trace.capture_len, frames, ARRAY_SIZE(frames));
    twfRequire(n == 2 && frames[0].flags == kMuxFlagData && frames[0].length == 32 && frames[1].flags == kMuxFlagClose,
               "child close reordered the parent's queued Data and Close");
    fixtureTeardown(&f);
}

static void caseQueuedSpliceNestedOutput(void)
{
    twfSetCase("queued pipe Resume settles charge before nested output and synchronous Pause+Resume");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pqParentSink(&f)->pqPayloadSlot = pqSettledParentSink;
    pqParentPause(&f);
    sbuf_t *input  = pqSplicePattern(&f, 32);
    pqExpectedPipe = sbufSpliceMetadata(input).pipefd[0];
    pqSend(f.mux, f.child_l, input);
    twfRequire(pqMaterializedBodyBytes == 0, "queued reentrancy fixture materialized its body early");
    pqNestedAt = pqToggleAt = 1;
    pqParentResume(&f);
    muxTestSettle();
    twfRequire(pqDeliveries == 2 && pqSpliceParentDeliveries == 1 && muxOutputCharge(pqOutput(&f)) == 0,
               "reentrant queued output stranded a buffer or leaked queue charge");
    frame_view_t   frames[3];
    const unsigned n = parseFrames(f.capture, f.trace.capture_len, frames, ARRAY_SIZE(frames));
    twfRequire(n == 2 && frames[0].length == 32 && frames[1].length == 4,
               "nested output overtook the original queued frame");
    fixtureTeardown(&f);
}

static input_result_t pqFinishOnPipeDelivery(tunnel_t *t, line_t *l, input_t *input)
{
    discard pqAccountingChildSink(t, l, input);
    pqFinish(pqFixture->mux, l);
    return kInputReady;
}

static void caseQueuedSpliceChildDiesOnDelivery(void)
{
    twfSetCase("a child may die on pipe delivery after its queue charge is released");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pq_state_t  *parent  = lineGetState(f.parent_l, f.mux);
    pq_state_t  *child   = lineGetState(f.child_l, f.mux);
    line_t      *sibling = pqSibling(&f, parent, 100);

    sbuf_t *input         = pqSplicePattern(&f, 32);
    pqExpectedPipe        = sbufSpliceMetadata(input).pipefd[0];
    pqExpectedChildLength = 32;
    pqExpectSpliceChild   = true;
    twfRequire(queueDecoded(child, input), "failed to queue child-death fixture");
#ifdef MUX_OUTPUT_CLIENT
    f.prev->fnPayloadD = pqFinishOnPipeDelivery;
#else
    f.next->fnPayloadU = pqFinishOnPipeDelivery;
#endif
    lineRef(f.child_l);
    pqUnblockDecodedChild(&f);
    twfRequire(! lineIsAlive(f.child_l) && lineIsAlive(f.parent_l) && lineIsAlive(sibling) &&
                   pqSpliceChildDeliveries == 1,
               "reentrant child close leaked cost or killed an unrelated line");
    lineUnref(f.child_l);
    f.child_l = sibling;
    fixtureTeardown(&f);
}

static void caseSpliceLocalLimit(bool parent_output, bool refuse_entry)
{
    twfSetCase("local queue budgets preserve splice representation and equality/refusal rules");
    pq_fixture_t f;
    pqSetup(&f);
    pqSetSpliceSinks(&f);
    pq_tstate_t *ts     = tunnelGetState(f.mux);
    pq_state_t  *parent = lineGetState(f.parent_l, f.mux);
    pq_state_t  *child  = lineGetState(f.child_l, f.mux);

    sbuf_t      *input        = pqSplicePattern(&f, 32);
    const size_t entry_charge = sbufGetQueueCharge(input);
    pqExpectedPipe            = sbufSpliceMetadata(input).pipefd[0];
    pqExpectedChildLength     = 32;
    pqExpectSpliceChild       = true;
    if (parent_output)
    {
        const size_t cost                        = entry_charge + tunnelQueuedEventSize();
        ts->limits.parent_write_limit = (uint32_t) (cost - (refuse_entry ? 1U : 0U));
        ts->limits.parent_write_pause_threshold  = 1;
        ts->limits.parent_write_resume_threshold = 0;
        pqParentPause(&f);
    }
    else
    {
        setReceiveLimits(parent,
                         &ts->limits,
                         (uint32_t) (entry_charge + tunnelQueuedEventSize() - (refuse_entry ? 1 : 0)),
                         ts->limits.parent_buffer_limit);
    }
    lineRef(f.parent_l);
    lineRef(f.child_l);
    if (parent_output)
        pqSend(f.mux, f.child_l, input);
    else
        discard queueDecoded(child, input);
    twfRequire(pqMaterializedBodyBytes == 0, "local queue limit materialized a valid splice body");
    if (refuse_entry)
    {
        twfRequireLineStateZeroed(f.child_l, f.mux, "refusal kept the receiver associated");
        twfRequire(f.child_l->aborting && ! lineIsAlive(f.child_l) && lineIsAlive(f.parent_l) == ! parent_output &&
                       (! parent_output || (f.parent_l->aborting && ! pqDeliveries)) && ! pqSpliceChildDeliveries &&
                       ! pqSpliceParentDeliveries,
                   "one-byte shortage failed the wrong endpoint or emitted bytes");
    }
    else if (parent_output)
    {
        twfRequire(muxOutputCharge(pqOutput(&f)) == ts->limits.parent_write_limit,
                   "exact-fit parent output refused a pipe");
        pqParentResume(&f);
        muxTestSettle();
        frame_view_t   frames[2];
        const unsigned count = parseFrames(f.capture, f.trace.capture_len, frames, ARRAY_SIZE(frames));
        twfRequire(count == 1 && frames[0].flags == kMuxFlagData && frames[0].length == 32,
                   "splice output changed exact frame boundaries");
        for (uint32_t i = 0; i < 32; ++i)
            twfRequire(frames[0].data[i] == patternByte(i), "splice output changed payload bytes");
    }
    else
    {
        twfRequire(frameCost(child->l).charge == ts->limits.child_buffer_limit, "splice child refused an exact fit");
        pqUnblockDecodedChild(&f);
        twfRequire(pqSpliceChildDeliveries == 1, "splice child did not Resume exactly once");
    }
    const bool parent_dead = ! lineIsAlive(f.parent_l);
    const bool child_dead  = ! lineIsAlive(f.child_l);
    lineUnref(f.child_l);
    lineUnref(f.parent_l);
    if (child_dead)
        f.child_l = NULL;
    if (parent_dead)
        f.parent_l = NULL;
    fixtureTeardown(&f);
}

static void runBoundedSpliceRetentionCases(void)
{
    for (unsigned output = 0; output < 2; ++output)
        for (unsigned refusal = 0; refusal < 2; ++refusal)
            caseSpliceLocalLimit(output != 0, refusal != 0);
    caseIndependentSpliceRetention();
    caseQueuedSpliceOutlivesChild();
    caseQueuedSpliceNestedOutput();
    caseQueuedSpliceChildDiesOnDelivery();
}
#endif
