/*
 * Covers: mux receive limits cases; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 */
/* Included by both Mux fixtures. Carrier bytes enter the normal WW receive path. */
#pragma once

static void pqReleaseClosedFixtureRefs(pq_fixture_t *f)
{
    bool parent_dead = ! lineIsAlive(f->parent_l);
    bool child_dead  = ! lineIsAlive(f->child_l);
    lineUnref(f->parent_l);
    lineUnref(f->child_l);
    if (parent_dead)
        f->parent_l = NULL;
    if (child_dead)
        f->child_l = NULL;
}

static void caseIncomingReceiveLimit(bool unlimited, bool partial_header)
{
    twfSetCase("incoming-only retention respects parent equality, including partial headers and unlimited mode");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts         = tunnelGetState(f.mux);
    sbuf_t      *input      = sbufCreateWithPadding(kMuxFrameLength + 1, bufferpoolGetLargeBufferPadding(f.env.pool));
    const size_t charge     = sbufGetQueueCharge(input) + tunnelInputSegmentSize();
    pq_state_t  *parent     = lineGetState(f.parent_l, f.mux);
    setReceiveLimits(parent, &ts->limits, ts->limits.child_buffer_limit, unlimited ? 0 : (uint32_t) charge);
    tunnelHoldInput(pqSource(&f), f.child_l, kReceiveUp);
    if (partial_header)
    {
        /* An unread partial header owns its allocation and segment as well. */
        sbufSetLength(input, 7);
        writeFrameHeader(sbufGetMutablePtr(input), 100, kMuxFlagData, kTestChildCid);
    }
    else
    {
        sbufSetLength(input, kMuxFrameLength + 1);
        writeFrameHeader(sbufGetMutablePtr(input), 100, kMuxFlagData, kTestChildCid);
        sbufGetMutablePtr(input)[kMuxFrameLength] = 17;
    }
    pqReceive(f.mux, f.parent_l, input);
    const size_t expected = charge;
    twfRequire(! muxChildQueueUsage(parent->parent_state).charge &&
                   bufferbudgetGetUsage(&parent->parent_state->receive->budget).charge == expected &&
                   parent->parent_state->assembly_charge == expected &&
                   lineInputCost(f.parent_l, kReceiveUp).charge == expected &&
                   tunnelInputBytes(f.mux, f.parent_l, kReceiveUp) == (partial_header ? 7 : 1),
               "the partial header or body did not fit exactly with its metadata");
    fixtureTeardown(&f);
}

#if WW_HAVE_SPLICE
static void caseReceiveCompaction(bool beneficial)
{
    twfSetCase("receive pressure compacts only for a strict saving and preserves frame fields and body");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts     = tunnelGetState(f.mux);
    pq_state_t  *parent = lineGetState(f.parent_l, f.mux);
    // The carrier observes pressure controls separately from the child data.
    pqSetSpliceSinks(&f);
    pqExpectSpliceChild   = -1;
    pqExpectedPipe        = -1;
    pqExpectedChildLength = 100;
    uint8_t      header[kMuxFrameLength];
    writeFrameHeader(header, beneficial ? 100 : 10, kMuxFlagData, kTestChildCid);
    sbuf_t *header_buffer = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(header_buffer, sizeof(header));
    sbufWrite(header_buffer, header, sizeof(header));
    tunnelHoldInput(pqSource(&f), f.child_l, kReceiveUp);
    const size_t one = sizeof(sbuf_t) + bufferpoolGetSpliceBufferPadding(f.env.pool) + 1 + kSbufAllocationAlignment;
    buffer_pool_fit_t fit;
    twfRequire(bufferpoolQueryBestFit(f.env.pool, 100, bufferpoolGetLargeBufferPadding(f.env.pool), &fit),
               "bad compaction geometry");
    setReceiveLimits(parent,
                     &ts->limits,
                     ts->limits.child_buffer_limit,
                     beneficial ? (uint32_t) (fit.allocation_charge + tunnelQueuedEventSize()) : (uint32_t) (one - 1));
    pqReceive(f.mux, f.parent_l, header_buffer);
    lineRef(f.parent_l);
    lineRef(f.child_l);
    pqMaterializedBodyBytes = 0;
    for (uint32_t i = 0; i < (beneficial ? 99U : 1U); ++i)
    {
        pqReceive(f.mux, f.parent_l, pqTinyCarrierByte(&f, i, true));
    }
    if (beneficial)
    {
        twfRequire(parent->parent_state != NULL && pqMaterializedBodyBytes > 0 &&
                       tunnelInputBytes(f.mux, f.parent_l, kReceiveUp) == 99 &&
                       parent->parent_state->assembly_charge < ts->limits.parent_buffer_limit &&
                       parent->parent_state->reading_frame && parent->parent_state->read_frame.length == 100 &&
                       parent->parent_state->read_frame.cid == kTestChildCid,
                   "beneficial pressure compaction lost bytes, header, or charge bound");
        const uint8_t last = patternByte(99);
        pqReceiveBytes(&f, &last, 1);
        tunnelReleaseInput(pqSource(&f), f.child_l, kReceiveUp);
        muxTestSettle();
        twfRequire(pqSpliceChildDeliveries && pqDeliveredChildBytes == 100, "compacted frame lost available bytes");
    }
    else
    {
        twfRequire(lineIsAlive(f.parent_l) && ! lineIsAlive(f.child_l) && f.child_l->aborting &&
                       parent->parent_state->discard_frame && ! parent->parent_state->assembly_charge,
                   "an identified incomplete body failed the wrong line");
        twfRequire(pqMaterializedBodyBytes == 0, "non-beneficial pressure converted pipe before rejecting");
    }
    pqReleaseClosedFixtureRefs(&f);
    fixtureTeardown(&f);
}
#endif

static void pqDieDuringPressureClose(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard t;
    if (line == pqFixture->child_l && reason == kLineCleanupAbort)
        pqRequestParentLoss(pqFixture);
}

static void caseCombinedReceivePressure(bool kill_parent, bool exact)
{
    twfSetCase("combined receive pressure applies only to the incomplete body on arrival");
    pq_fixture_t f;
    pqSetup(&f);
    pq_tstate_t *ts          = tunnelGetState(f.mux);
    pq_state_t  *parent      = lineGetState(f.parent_l, f.mux);
    line_t      *children[3] = {f.child_l, pqSibling(&f, parent, 20), pqSibling(&f, parent, 21)};
    const size_t cost        = decodedCost(f.env.pool, 1);
    sbuf_t      *minimum     = sbufCreateWithPadding(1, bufferpoolGetLargeBufferPadding(f.env.pool));
    const size_t incoming    = sbufGetQueueCharge(minimum) + tunnelInputSegmentSize();
    bufferpoolReuseBuffer(f.env.pool, minimum);
    setReceiveLimits(
        parent, &ts->limits, ts->limits.child_buffer_limit, (uint32_t) (incoming + 3 * cost - (exact ? 0 : 1)));
    for (unsigned i = 0; i < 3; ++i)
    {
        pq_state_t *child           = lineGetState(children[i], f.mux);
        child->open_frame_submitted = true;
        twfRequire(queueDecoded(child, makePatternPayload(&f, 1)) && frameCost(children[i]).charge == cost,
                   "could not seed three equally charged children");
    }
    if (kill_parent)
        pqSource(&f)->onLineCleanup = pqDieDuringPressureClose;
    uint8_t header[9];
    writeFrameHeader(header, 100, kMuxFlagData, kTestChildCid);
    header[8] = 17;
    pqReceiveBytes(&f, header, sizeof(header));
    muxTestSettle();
    twfRequire(lineIsAlive(f.child_l) == exact && lineIsAlive(f.parent_l) == ! kill_parent &&
                   lineIsAlive(children[1]) && lineIsAlive(children[2]),
               "one-byte assembly excess displaced a sibling or missed carrier death");
    if (! kill_parent)
    {
        twfRequire(muxChildQueueUsage(parent->parent_state).charge == (exact ? 3 : 2) * cost &&
                       parent->parent_state->assembly_charge == (exact ? incoming : 0) &&
                       parent->parent_state->discard_frame == ! exact && parent->children_count == (exact ? 3 : 2),
                   "assembly changed an unrelated child charge or kept the lost suffix");
        if (! exact)
        {
            uint8_t rest[99 + kMuxFrameLength + 1] = {0};
            writeFrameHeader(rest + 99, 1, kMuxFlagData, 21);
            rest[sizeof(rest) - 1] = 0x9a;
            pqReceiveBytes(&f, rest, sizeof(rest));
            twfRequire(! parent->parent_state->reading_frame && frameQueued(children[2]) == 2,
                       "discarding the lost body's suffix misaligned a sibling frame");
        }
    }
    frameUnblock(&f, children[1]);
    frameUnblock(&f, children[2]);
    twfRequire(pqChildDeliveries(&f) == (! kill_parent && ! exact ? 3U : 2U),
               "pressure against one incomplete body stranded a sibling");
    fixtureTeardown(&f);
}

#if WW_HAVE_SPLICE
#include <dirent.h>
#include <fcntl.h>

static size_t pqOpenDescriptorCount(void)
{
    DIR *directory = opendir("/proc/self/fd");
    twfRequire(directory != NULL, "cannot inspect high-child fixture descriptors");
    size_t         count = 0;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL)
        if (entry->d_name[0] != '.')
            ++count;
    closedir(directory);
    return count;
}

static void pqQuietBorrowedFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void caseThousandsOfChildren(void)
{
    twfSetCase("10000 children across four parents reserve no pipes and retain independently");
    pq_fixture_t f;
    pqSetup(&f);
    line_t      *parents[4]  = {f.parent_l};
    line_t     **children    = memoryAllocate(10000 * sizeof(*children));
    const size_t descriptors = pqOpenDescriptorCount();
    for (unsigned p = 0; p < 4; ++p)
    {
        if (p != 0)
        {
            parents[p] = frameParent(&f);
        }
        lineRef(parents[p]);
        pq_state_t *parent = lineGetState(parents[p], f.mux);
        for (unsigned c = 0; c < 2500; ++c)
        {
            line_t *child          = p == 0 && c == 0 ? f.child_l : pqSibling(&f, parent, 100 + c);
            children[p * 2500 + c] = child;
            lineRef(child);
            ((pq_state_t *) lineGetState(child, f.mux))->open_frame_submitted = true;
        }
        twfRequire(parent->children_count == 2500 && muxChildQueueUsage(parent->parent_state).charge == 0 &&
                       muxOutputCharge(&parent->parent_state->output) == 0 &&
                       parent->parent_state->assembly_charge == 0,
                   "idle children acquired queue charges");
    }
    twfRequire(pqOpenDescriptorCount() == descriptors, "open-child count reserved pipe descriptors");
    pqMaterializedBodyBytes = 0;
    for (unsigned p = 0; p < 4; ++p)
    {
        pq_state_t *parent = lineGetState(parents[p], f.mux);
        pq_state_t *child  = lineGetState(children[p * 2500], f.mux);
        tunnelHoldPressure(pqParentSink(&f), parents[p], ! kReceiveUp);
        for (unsigned i = 0; i < 40; ++i)
        {
            sbuf_t *input = pqIndependentSpliceByte(&f, patternByte(0), 1);
            if (p % 2 == 0)
                twfRequire(queueDecoded(child, input) && frameQueued(children[p * 2500]) == i + 1,
                           "a receive queue lost a retained pipe");
            else
            {
                const int    fd = sbufSpliceMetadata(input).pipefd[0];
                const size_t cost = sbufGetQueueCharge(input) + tunnelQueuedEventSize();
                pqSend(f.mux, children[p * 2500 + i], input);
                twfRequire(fcntl(fd, F_GETFD) != -1 &&
                               muxOutputCharge(&parent->parent_state->output) == (i + 1U) * cost,
                           "another parent's retention lost a pipe or its charge");
            }
        }
    }
    twfRequire(pqMaterializedBodyBytes == 0, "independent parent retention read body bytes");
    f.prev->fnFinishD                      = pqQuietBorrowedFinish;
    f.next->fnFinishU                      = pqQuietBorrowedFinish;
    const ww_lifecycle_context_t *shutdown = wwLifecycleProcessShutdown();
    discard                       wloopRequestQuiesce(f.env.loop);
    pqQuiesce(f.mux, 0, shutdown);
    wloopQuiesceNormalWork(f.env.loop);
#ifndef MUX_OUTPUT_CLIENT
    /* The source owns the server parents. Client parents belong to worker Stop. */
    for (unsigned p = 0; p < 4; ++p)
    {
        closeFrameEndpoint(f.prev, parents[p]);
    }
#endif
    pqStop(f.mux, 0, shutdown);
    for (unsigned c = 0; c < 10000; ++c)
    {
        twfRequire(! lineIsAlive(children[c]), "high-child shutdown retained an owned/source line");
        twfRequireLineStateZeroed(children[c], f.mux, "high-child cleanup retained state");
        lineUnref(children[c]);
    }
    for (unsigned p = 0; p < 4; ++p)
    {
        twfRequire(! lineIsAlive(parents[p]), "high-child parent shutdown left a live line");
        twfRequireLineStateZeroed(parents[p], f.mux, "high-child cleanup retained parent stream/output");
        lineUnref(parents[p]);
    }
    f.parent_l = f.child_l = NULL;
    memoryFree(children);
    fixtureTeardown(&f);
}
#endif

static void runReceiveLimitCases(void)
{
    caseIncomingReceiveLimit(false, false);
    caseIncomingReceiveLimit(true, false);
    caseIncomingReceiveLimit(false, true);
    caseCombinedReceivePressure(false, true);
    caseCombinedReceivePressure(false, false);
    caseCombinedReceivePressure(true, false);
#if WW_HAVE_SPLICE
    caseThousandsOfChildren();
    caseReceiveCompaction(false);
    caseReceiveCompaction(true);
#endif
}
