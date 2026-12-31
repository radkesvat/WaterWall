#pragma once

/*
 * MuxServer -> A -> B -> C -> service, mirrored downstream from MuxClient.
 * Relays and the endpoint can retire independently. Trace their input before
 * forwarding so a Finish that overtakes a parked byte fails at that exact hop.
 */
static struct
{
    unsigned visits[4];
    unsigned finishes[4];
    unsigned sibling;
    unsigned generated;
    bool     empty;
} pqSerial;

static unsigned pqHop(tunnel_t *receiver)
{
    for (unsigned i = 0; i < 3; ++i)
        if (receiver == pqFixture->hops[i])
            return i;
    twfRequire(receiver == pqSource(pqFixture), "unexpected serial receiver");
    return 3;
}

static void pqForwardDecoded(tunnel_t *hop, line_t *line, sbuf_t *buf)
{
    if (kReceiveUp)
        tunnelNextUpstreamPayload(hop, line, buf);
    else
        tunnelPrevDownstreamPayload(hop, line, buf);
}

static input_result_t pqSerialPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    const unsigned i = pqHop(t);
    if (line == pqFixture->child_l)
    {
        twfRequire(! pqSerial.finishes[i] && pqSerial.visits[i] < 3 && sbufGetLength(buf) == 1 &&
                       *sbufGetRawPtr(buf) == 'x' + pqSerial.visits[i],
                   "a serial receiver lost or reordered a byte");
        if (++pqSerial.visits[i] == 2 && i == 3)
            frameBlock(pqFixture, line);
    }
    else if (i == 3)
    {
        twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 's', "sibling bytes changed in transit");
        ++pqSerial.sibling;
    }
    if (i < 3)
        pqForwardDecoded(t, line, buf);
    else
        lineReuseBuffer(line, buf);
    return kInputReady;
}

static void pqSerialFinish(tunnel_t *t, line_t *line)
{
    if (line != pqFixture->child_l)
        return;
    const unsigned i = pqHop(t);
    twfRequire(pqSerial.visits[i] == 3 && ++pqSerial.finishes[i] == 1,
               "a relay finished before its last byte or finished twice");
}

static void pqSetupSerial(pq_fixture_t *f)
{
    frameSerialPath = true;
    pqSetup(f);
    frameSerialPath = false;
    memoryZero(&pqSerial, sizeof(pqSerial));
    ((pq_state_t *) lineGetState(f->child_l, f->mux))->open_frame_submitted = true;
}

static void caseSerialReaderEOF(bool lose_parent)
{
    twfSetCase(lose_parent
                   ? "a missing body for a departed reader cannot cancel an earlier write"
                   : "ordered EOF through transparent relays keeps the earlier write and releases wire pressure");
    pq_fixture_t f;
    pqSetupSerial(&f);
    for (unsigned i = 0; i < ARRAY_SIZE(f.hops); ++i)
        tunnelMakeTransparent(f.hops[i], f.child_l);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.child_buffer_resume_threshold = 1;
    // The accepted write occupies the whole receive allowance. Even one
    // obsolete reply queued at the first relay would abort this child.
    setReceiveLimits(lineGetState(f.parent_l, f.mux),
                     &ts->limits,
                     (uint32_t) decodedCost(f.env.pool, 1),
                     ts->limits.parent_buffer_limit);
    frameBlock(&f, f.child_l);
    uint8_t input[kMuxFrameLength + 1];
    appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 'x');
    pqReceiveBytes(&f, input, sizeof(input));
    muxTestSettle();
    twfRequire(frameQueued(f.child_l) == 1 && pqDeliveries == 1, "the reader did not pause the peer");
    if (lose_parent)
    {
        // Only the next header arrives. There is no body to revisit
        // between reader EOF and forced carrier loss.
        pqReceiveBytes(&f, input, kMuxFrameLength);
        muxTestSettle();
        twfRequire(muxReactiveHasPendingData(lineGetState(f.child_l, f.mux)), "missing incomplete Data frame");
    }
    tunnelCloseAfterInput(pqSource(&f), f.child_l, kReceiveUp);
    muxTestSettle();
    frame_view_t controls[2];
    twfRequire(tunnelStreamReaderGone(f.mux, f.child_l, kReceiveUp) &&
                   ! tunnelOutputSealed(f.mux, f.child_l, kReceiveUp) &&
                   parseFrames(f.capture, f.trace.capture_len, controls, 2) == 2 &&
                   controls[0].flags == kMuxFlagFlowPause && controls[1].flags == kMuxFlagFlowResume,
               "the reader left its peer paused until Finish could cross the relays");
    if (lose_parent)
        tunnelFailLine(f.mux, f.parent_l);
    else
    {
        appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 'y');
        pqReceiveBytes(&f, input, sizeof(input));
    }
    muxTestSettle();
    twfRequire(lineIsAlive(f.child_l) && frameQueued(f.child_l) == 1 && pqDeliveries == 2,
               "an obsolete reply displaced the pending write or paused the peer again");
    f.trace.capture_len = 0;
    frameUnblock(&f, f.child_l);
    muxTestSettle();
    twfRequire(! lineIsAlive(f.child_l) && ! f.child_l->aborting && pqChildDeliveries(&f) == 1 && f.capture[0] == 'x' &&
                   pqDeliveries == (lose_parent ? 2U : 3U) && lineIsAlive(f.parent_l) == ! lose_parent,
               "ordered EOF lost the earlier write or disrupted the carrier");
    fixtureTeardown(&f);
}

static void caseSerialGates(bool sink_first, bool close, bool lose_parent)
{
    twfSetCase("independent serial child gates preserve x y z at each receiver and retire in order");
    pq_fixture_t f;
    pqSetupSerial(&f);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    ts->limits.child_buffer_resume_threshold = 3;
    pq_state_t *parent                       = lineGetState(f.parent_l, f.mux);
    discard     pqSibling(&f, parent, 100);
    for (unsigned i = 0; i < 4; ++i)
    {
        tunnel_t *receiver = i < 3 ? f.hops[i] : pqSource(&f);
        if (kReceiveUp)
        {
            receiver->fnPayloadU = pqSerialPayload;
            receiver->fnFinishU  = pqSerialFinish;
        }
        else
        {
            receiver->fnPayloadD = pqSerialPayload;
            receiver->fnFinishD  = pqSerialFinish;
        }
    }
    frameBlock(&f, f.child_l);
    tunnel_t *b = f.hops[1];
    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, b, f.child_l, kReceiveUp);
    uint8_t input[5 * kMuxFrameLength + 4];
    size_t  off = 0;
    for (uint8_t v = 'x'; v <= 'z'; ++v)
        off = appendInputFrame(input, off, kTestChildCid, kMuxFlagData, 1, v);
    if (close)
        off = appendInputFrame(input, off, kTestChildCid, kMuxFlagClose, 0, 0);
    off = appendInputFrame(input, off, 100, kMuxFlagData, 1, 's');
    pqReceiveBytes(&f, input, (uint32_t) off);
    muxTestSettle();
    const size_t   cost     = splitCost(f.env.pool, 1);
    const uint64_t deadline = twfCloseDeadlineMS(f.child_l);
    twfRequire(pqSerial.sibling == 1 && pqSerial.visits[0] == 3 && pqSerial.finishes[0] == (unsigned) close &&
                   ! pqSerial.visits[1] && ! pqSerial.visits[2] && ! pqSerial.visits[3] && ! ! deadline == close &&
                   frameQueued(f.child_l) == 3 && frameCost(f.child_l).charge == 3 * cost &&
                   f.child_l->backlog_count == 3U + close && linePayloadParked(f.child_l, kReceiveUp) &&
                   pqDeliveries == 1,
               "the first hop lost charged work, impeded a sibling or sent a stale control");
    mux_reactive_worker_t *worker = &ts->worker_states[0].reactive;
    if (lose_parent)
    {
        pqLoseFixtureParent(&f, f.parent_l);
        muxTestSettle();
        twfRequire(! lineTunnelIsAttached(f.child_l, f.mux) && worker->blocked_count == 1 &&
                       worker->blocked_charge == 3 * cost && twfCloseDeadlineMS(f.child_l) == deadline,
                   "detachment after relay retirement lost or duplicated a blocked charge");
    }
    if (sink_first)
    {
        frameUnblock(&f, f.child_l);
        muxTestSettle();
        twfRequire(! pqSerial.visits[1] && ! pqSerial.visits[3] && frameQueued(f.child_l) == 3,
                   "opening the endpoint bypassed B");
    }
    twfReleasePayload(&gate);
    muxTestSettle();
    twfRequire(pqSerial.visits[1] == 3 && pqSerial.visits[2] == 3 && pqSerial.finishes[1] == (unsigned) close &&
                   pqSerial.finishes[2] == (unsigned) close &&
                   frameCost(f.child_l).charge == (sink_first ? 1 : 3) * cost &&
                   linePayloadParked(f.child_l, kReceiveUp) && pqDeliveries == 1,
               "forwarding through B and C double charged a record or released pressure at a temporary zero");
    if (! sink_first)
    {
        twfRequire(! pqSerial.visits[3], "unblocking B also opened the endpoint");
        frameUnblock(&f, f.child_l);
        muxTestSettle();
    }
    twfRequire(pqSerial.visits[3] == 2 && ! pqSerial.finishes[3] && frameQueued(f.child_l) == 1 &&
                   frameCost(f.child_l).charge == cost && f.child_l->backlog_count == 1U + close &&
                   twfCloseDeadlineMS(f.child_l) == deadline && pqDeliveries == 1 &&
                   (! lose_parent || (worker->blocked_count == 1 && worker->blocked_charge == cost)),
               "the endpoint's reblock on y allowed z, Finish or FlowResume through");
    frameUnblock(&f, f.child_l);
    muxTestSettle();
    twfRequire(pqSerial.visits[3] == 3 && pqSerial.finishes[3] == (unsigned) close &&
                   lineIsAlive(f.child_l) == ! close && ! f.child_l->aborting && ! frameCost(f.child_l).charge &&
                   ! worker->blocked_count && ! worker->blocked_charge && ! worker->detached_count,
               "the final gate release retained a charge or lost z and Finish");
    if (! close)
    {
        frame_view_t controls[2];
        twfRequire(parseFrames(f.capture, f.trace.capture_len, controls, 2) == 2 &&
                       controls[0].flags == kMuxFlagFlowPause && controls[1].flags == kMuxFlagFlowResume,
                   "an open CID lost its one wire pressure pair");
    }
    fixtureTeardown(&f);
}

enum
{
    kSerialSuffix = 100U * 1024U
};

/* Merge the two decoded bytes at A, then expand the resulting run into
 * two deliveries. B and C only forward. The endpoint gate must charge
 * those new records and their current lengths, including an empty tail. */
static input_result_t pqTransformAtA(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 'x' + pqSerial.generated,
               "the transform lost a byte or was invoked out of order");
    lineReuseBuffer(line, buf);
    if (++pqSerial.generated == 1)
        return kInputReady;
    pqForwardDecoded(t, line, decodedInput(lineGetBufferPool(line), kMuxDefaultChildBufferResumeThreshold));
    pqForwardDecoded(t, line, decodedInput(lineGetBufferPool(line), pqSerial.empty ? 0 : kSerialSuffix));
    return kInputReady;
}

static input_result_t pqTransformedSink(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    unsigned      *count  = &pqSerial.visits[3];
    const uint32_t length = ! (*count) ? kMuxDefaultChildBufferResumeThreshold : pqSerial.empty ? 0 : kSerialSuffix;
    twfRequire((*count)++ < 2 && sbufGetLength(buf) == length, "unexpected expanded delivery length or order");
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void pqDestinationSignal(pq_fixture_t *f, bool paused)
{
    // Hold at the last relay so release can propagate through A and B
    // while the endpoint's independent delivery gate remains closed.
    if (paused)
        tunnelHoldPressure(f->hops[2], f->child_l, kReceiveUp);
    else
        tunnelReleaseInput(f->hops[2], f->child_l, kReceiveUp);
    muxTestSettle();
}

static void caseSerialThreshold(bool disabled, bool empty, bool holds)
{
    twfSetCase("wire pressure counts transformed bytes, runnable tails and empty WW records at later hops");
    pq_fixture_t f;
    pqSetupSerial(&f);
    pq_tstate_t *ts                          = tunnelGetState(f.mux);
    pq_state_t  *child                       = lineGetState(f.child_l, f.mux);
    const size_t high                        = kMuxDefaultChildBufferResumeThreshold;
    const size_t tail                        = empty ? 0 : kSerialSuffix;
    ts->limits.child_buffer_resume_threshold = disabled ? 0 : high;
    pqSerial.empty                           = empty;
    if (kReceiveUp)
    {
        f.hops[0]->fnPayloadU = pqTransformAtA;
        f.next->fnPayloadU    = pqTransformedSink;
    }
    else
    {
        f.hops[0]->fnPayloadD = pqTransformAtA;
        f.prev->fnPayloadD    = pqTransformedSink;
    }
    tunnelRequireControlInput(f.hops[2], f.child_l, kReceiveUp, true);
    frameBlock(&f, f.child_l);
    uint8_t input[2 * (kMuxFrameLength + 1)];
    size_t  off = appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 'x');
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagData, 1, 'y');
    pqReceiveBytes(&f, input, (uint32_t) off);
    muxTestSettle();
    twfRequire(pqSerial.generated == 2 && ! pqSerial.visits[3] && frameQueued(f.child_l) == 2 &&
                   frameCost(f.child_l).bytes == high + tail && linePayloadParked(f.child_l, kReceiveUp) &&
                   linePayloadAttempts(f.child_l, kReceiveUp) == 2 && pqDeliveries == (unsigned) ! disabled,
               "the threshold did not reflect the lengths now parked beyond A");
    pqDestinationSignal(&f, true);
    if (! holds)
        pqDestinationSignal(&f, false);
    twfRequire(child->flow_paused_sent && tunnelConsumerPaused(f.mux, child->l, kReceiveUp) == holds &&
                   pqDeliveries == 1,
               "a local Pause was duplicated or Resume bypassed the closed gate");

    pqTurns                    = 0;
    pqParentSink(&f)->fnEstD   = pqReleaseAtBoundary;
    tunnelDownstreamEst(pqParentSink(&f), f.parent_l);
    twfRequire(pqSerial.visits[3] == 1 && frameQueued(f.child_l) == 1 && frameCost(f.child_l).bytes == tail &&
                   frameCost(f.child_l).charge > tail && ! linePayloadParked(f.child_l, kReceiveUp) &&
                   child->flow_paused_sent == (disabled || holds),
               "the decision at the worker boundary confused Q, N, runnable work and local pressure");
    muxTestSettle();
    twfRequire(pqSerial.visits[3] == 2 && ! frameCost(f.child_l).charge && child->flow_paused_sent == holds,
               "local delivery waited for a wire round trip or released pressure before the receiver");
    if (holds)
        pqDestinationSignal(&f, false);
    frame_view_t controls[2];
    twfRequire(parseFrames(f.capture, f.trace.capture_len, controls, 2) == 2 &&
                   controls[0].flags == kMuxFlagFlowPause && controls[1].flags == kMuxFlagFlowResume,
               "the transformed stream did not emit exactly one pair of controls");
    fixtureTeardown(&f);
}

#ifdef MUX_OUTPUT_CLIENT
static size_t pqPriorCharge;

static void pqInitWithReply(tunnel_t *t, line_t *line)
{
    sbuf_t *reply = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(reply, 1);
    sbufWriteUI8(reply, 'r');
    pqPriorCharge = sbufGetQueueCharge(reply) + tunnelQueuedEventSize();
    twfRequire(tunnelSubmitPayload(t, line, false, reply, NULL, NULL) == kTunnelPayloadQueued &&
                   frameCost(line).charge == pqPriorCharge && line->directions[false].budget == &line->default_budget,
               "a reply created before MuxClient Init did not use the borrowed line's original budget");
    tunnelPrevDownstreamEst(t, line);
    tunnelPrevDownstreamEst(t, line);
    twfRequire(line->backlog_count == 3 && frameCost(line).charge == pqPriorCharge,
               "pending controls changed the charge before the borrowed transfer");
    tunnelNextUpstreamInit(t, line);
}

/* The relay emits a downstream reply before starting MuxClient. This
 * exercises a real charged reversal during Init, before Est or CID
 * publication. The unrelated direction has its own existing override. */
static void caseBorrowedTransfer(bool refuse)
{
    twfSetCase("borrowed child transfer checks existing work before publishing its CID");
    pq_fixture_t f;
    pqSetupSerial(&f);
    pq_tstate_t *ts                       = tunnelGetState(f.mux);
    pq_state_t  *parent                   = lineGetState(f.parent_l, f.mux);
    parent->connection_id                 = kTestChildCid;
    parent->parent_state->selection_slot  = &ts->worker_states[0].selectable_parent;
    *parent->parent_state->selection_slot = f.parent_l;
    f.mux->fnInitU                        = muxclientTunnelUpstreamInit;
    f.hops[0]->fnInitU                    = pqInitWithReply;
    const size_t cost                     = pooledBufferCharge(f.env.pool, true) + tunnelQueuedEventSize();
    ts->limits.child_buffer_limit         = (uint32_t) (cost - refuse);
    buffer_budget_t other;
    bufferbudgetInit(&other, (buffer_budget_cost_t) {SIZE_MAX, 1024 * 1024});
    line_t *borrowed = frameLine(&f, f.prev);
    twfRequire(lineTryRebindBudget(f.prev, borrowed, true, &other, SIZE_MAX),
               "failed to reserve an unrelated directional override");
    frameBlock(&f, borrowed);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(borrowed), IP_PROTO_TCP);
    tunnelNextUpstreamInit(f.prev, borrowed);
    muxTestSettle();
    buffer_budget_t *receive = &parent->parent_state->receive->budget;
    twfRequire(pqPriorCharge == cost && parent->children_count == 1U + ! refuse &&
                   parent->connection_id == (mux_cid_t) kTestChildCid + ! refuse &&
                   ts->worker_states[0].reactive.bindings == 1U + ! refuse &&
                   bufferbudgetGetUsage(receive).charge == (refuse ? 0 : cost) && ! pqDeliveries,
               "preexisting charge was ignored or a refused child published its CID");
    if (refuse)
        twfRequire(! lineIsAlive(borrowed) && borrowed->aborting && ! f.trace.prev_est &&
                       ! muxFindChildByConnectionId(parent, kTestChildCid + 1),
                   "a failed rebind started the application or left a provisional association");
    else
    {
        twfRequire(lineIsAlive(borrowed) && f.trace.prev_est == 3 && frameQueued(borrowed) == 1 &&
                       borrowed->directions[false].budget == receive && borrowed->directions[true].budget == &other &&
                       ! bufferbudgetGetUsage(&borrowed->default_budget).charge,
                   "the successful transfer lost the opposite override or duplicated a reservation");
        frameUnblock(&f, borrowed);
        muxTestSettle();
        twfRequire(f.trace.capture_len == 1 && f.capture[0] == 'r' && ! bufferbudgetGetUsage(receive).charge,
                   "a transferred delivery released the old budget or changed the reply");
    }
    fixtureTeardown(&f);
    bufferbudgetAssertEmpty(&other);
}
#endif

enum
{
    kExpansionBytes = 4097
};

static input_result_t pqGrowDetached(tunnel_t *t, line_t *line, input_t *incoming)
{
    sbuf_t *input = inputTake(incoming);
    twfRequire(! lineTunnelIsAttached(line, pqFixture->mux) && ! lineIsAlive(pqFixture->parent_l) &&
                   sbufGetLength(input) == 1 && *sbufGetRawPtr(input) == 'x',
               "the transform did not outlive the Mux slot and its carrier");
    lineReuseBuffer(line, input);
    sbuf_t *output = bufferpoolGetBestFit(lineGetBufferPool(line), kExpansionBytes, 16);
    sbufSetLength(output, kExpansionBytes);
    memorySet(sbufGetMutablePtr(output), 'x', kExpansionBytes);
    pqForwardDecoded(t, line, output);
    return kInputReady;
}

static void caseDetachedGrowth(bool quota, bool node)
{
    twfSetCase("a blocked delivery generated after Mux retirement must acquire real detached and node capacity");
    pq_fixture_t f;
    pqSetupSerial(&f);
    pqParentSink(&f)->pqPayloadSlot = frameConsumeControl;
    pqBudgetFixtureParent(&f, 1);
    pq_tstate_t           *ts     = tunnelGetState(f.mux);
    mux_reactive_worker_t *worker = &ts->worker_states[0].reactive;
    mux_memory_budget_t   *budget = &ts->memory_budget;
    buffer_pool_fit_t      fit;
    twfRequire(bufferpoolQueryBestFit(f.env.pool, kExpansionBytes, 16, &fit), "failed to size the transformed record");
    const size_t total               = fit.allocation_charge + tunnelQueuedEventSize();
    ts->limits.detached_buffer_limit = (uint32_t) total + ! quota;
    const size_t initial             = splitCost(f.env.pool, 1);
    twfRequire(initial < total, "the test needs growth while forwarding");
    // A real endpoint, further along the path, is also blocked.
    frameBlock(&f, f.child_l);
    tunnel_t *b = f.hops[1];
    twf_payload_gate_t gate = {0};
    if (kReceiveUp)
    {
        b->fnPayloadU = pqGrowDetached;
        twfParkPayload(&gate, b, f.child_l, true);
    }
    else
    {
        b->fnPayloadD = pqGrowDetached;
        twfParkPayload(&gate, b, f.child_l, false);
    }
    uint8_t input[2 * kMuxFrameLength + 1];
    size_t  off = appendInputFrame(input, 0, kTestChildCid, kMuxFlagData, 1, 'x');
    off         = appendInputFrame(input, off, kTestChildCid, kMuxFlagClose, 0, 0);
    pqReceiveBytes(&f, input, (uint32_t) off);
    muxTestSettle();
    pqLoseFixtureParent(&f, f.parent_l);
    muxTestSettle();
    twfRequire(worker->blocked_count == 1 && worker->blocked_charge == initial &&
                   atomicLoadU64Relaxed(&budget->used) == initial,
               "the old detached reservation did not match the first parked receiver");
    // Hold independent capacity on the same node so that exactly one
    // byte is missing at the new receiver.
    const uint64_t other = node ? budget->limit - total + 1 : 0;
    twfRequire(muxMemoryAcquire(budget, other), "could not reserve the independent node share");
    twfReleasePayload(&gate);
    muxTestSettle();
    const bool fail = quota || node;
    twfRequire(lineIsAlive(f.child_l) == ! fail && f.child_l->aborting == fail &&
                   worker->blocked_count == (unsigned) ! fail && worker->blocked_charge == (fail ? 0 : total) &&
                   bufferbudgetGetUsage(&worker->detached).charge == worker->blocked_charge &&
                   atomicLoadU64Relaxed(&budget->used) == other + worker->blocked_charge && ! pqChildDeliveries(&f) &&
                   ! f.trace.next_finish && ! f.trace.prev_finish,
               "detached growth bypassed a limit, published partial work or leaked a reservation");
    muxMemoryRelease(budget, other);
    if (! fail)
    {
        f.trace.capture = NULL;
        frameUnblock(&f, f.child_l);
        muxTestSettle();
        twfRequire(! lineIsAlive(f.child_l) && ! f.child_l->aborting && pqChildDeliveries(&f) == 1 &&
                       f.trace.next_finish + f.trace.prev_finish == 1 &&
                       f.trace.next_payload_bytes + f.trace.prev_payload_bytes == kExpansionBytes,
                   "the transformed payload did not precede the terminal callback");
    }
    twfRequire(! worker->bindings && ! worker->detached_count && ! atomicLoadU64Relaxed(&budget->used),
               "the final child release retained node or worker ownership");
    fixtureTeardown(&f);
}
