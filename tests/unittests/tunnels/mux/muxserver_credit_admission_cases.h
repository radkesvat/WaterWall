/*
 * Cases for waterwall.muxserver_admission_reentrancy_unit. Drive a wire peer with
 * one or two negotiated slots so pending sessions and application-line
 * reservations can be checked independently on the same worker.
 */
#pragma once

static line_t *createCreditParent(muxserver_admission_fixture_t *fixture, uint32_t slots)
{
    muxserver_tstate_t *ts                = tunnelGetState(fixture->mux);
    ts->flow_control                      = kMuxCredit;
    ts->limits.max_children               = slots;
    ts->max_live_children                 = slots;
    ts->memory_fallback_max_live_children = slots;
    line_t             *parent            = fixtureCreateParent(fixture);
    muxserver_lstate_t *ls                = lineGetState(parent, fixture->mux);

    uint8_t                   preface[kMuxCreditPrefaceLength];
    const mux_credit_params_t offer = {.slots  = slots,
                                       .floor  = kMuxCreditFloor,
                                       .child  = kMuxMaxDataFrameLength,
                                       .parent = kMuxMaxDataFrameLength + (slots - 1U) * kMuxCreditFloor};
    muxEncodeCreditPreface(preface, &offer);
    fixture->trace.capture_len = 0;
    for (size_t i = 0; i < sizeof(preface); ++i)
    {
        twfRequire(fixture->trace.capture_len == 0, "server replied before receiving a complete preface");
        sbuf_t *buf = bufferpoolGetSmallBuffer(fixture->env.pool);
        sbufAppendBytesInPlace(buf, &preface[i], 1);
        tunnelNextUpstreamPayload(fixture->prev, parent, buf);
    }
    twfRequire(ls->parent_state != NULL && muxCreditReady(ls->parent_state->credit),
               "server failed to negotiate Credit Mux");
    twfRequire(fixture->trace.capture_len == sizeof(preface) &&
                   memoryCompare(fixture->capture, preface, kMuxFrameLength) == 0,
               "server did not send its preface before other frames");
    fixture->trace.capture_len = 0;
    return parent;
}

static void requireCreditFrame(const muxserver_admission_fixture_t *fixture, uint32_t offset, mux_cid_t cid,
                               uint8_t flags, uint32_t length)
{
    mux_frame_t frame;
    twfRequire(fixture->trace.capture_len >= offset + kMuxFrameLength + length, "server output incomplete");
    muxDecodeFrameHeader(fixture->capture + offset, &frame);
    twfRequire(frame.cid == cid && frame.flags == flags && frame.length == length, "unexpected server frame");
}

static void caseCreditIdleReset(void)
{
    twfSetCase("Credit Mux resets an idle service and retains its session through both Done obligations");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    sbuf_t             *start  = bufferpoolGetSmallBuffer(f.env.pool);
    writeFrameHeader(sbufAppendSpaceInPlace(start, kMuxFrameLength), 0, kMuxFlagOpen, 4);
    writeFrameHeader(sbufAppendSpaceInPlace(start, kMuxFrameLength), 0, kMuxFlagData, 4);
    tunnelNextUpstreamPayload(f.prev, parent, start);
    muxTestSettle();
    muxserver_lstate_t *child = muxFindChildByConnectionId(state, 4);
    twfRequire(child && ! child->child_has_payload_activity && ! f.trace.next_payload,
               "empty Data activated the service");
    line_t             *service = child->l;
    local_idle_item_t  *idle    = child->child_idle_item;
    local_idle_table_t *table   = idle->table;
    lineRef(service);
    localidletableTestSetNowMS(table, localidletableTestGetDeadline(idle));
    localidletableTestRunExpiry(table);
    muxTestSettle();
    requireCreditFrame(&f, 0, 4, kMuxFlagReset, 0);
    twfRequire(! lineIsAlive(service) && service->aborting && ! f.trace.next_finish && ! muxChildCount(state) &&
                   muxCreditCount(state->parent_state->credit) == 1,
               "idle expiry reported success or released the session before peer confirmation");
    twfRequireOwnedLineReclaimed(service, "expired Credit service");
    sendFrame(&f, parent, 4, kMuxFlagClose, 0);
    requireCreditFrame(&f, kMuxFrameLength, 4, kMuxFlagDone, 0);
    sendFrame(&f, parent, 4, kMuxFlagDone, 0);
    twfRequire(! muxCreditCount(state->parent_state->credit), "peer Done retained the expired session");
    sendFrame(&f, parent, 5, kMuxFlagOpen, 0);
    child = muxFindChildByConnectionId(state, 5);
    twfRequire(child != NULL, "expiry prevented reuse of the service slot");

    // The replacement service can speak first. Only a nonempty reply refreshes its idle deadline.
    service = child->l;
    lineRef(service);
    const uint64_t deadline = localidletableTestGetDeadline(child->child_idle_item);
    localidletableTestSetNowMS(table, deadline - 1U);
    tunnelPrevDownstreamPayload(f.next, service, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(lineCanStartWork(service, f.mux) && ! child->child_has_payload_activity &&
                   localidletableTestGetDeadline(child->child_idle_item) == deadline,
               "an empty Credit reply refreshed the service idle deadline");
    sbuf_t *reply = bufferpoolGetSmallBuffer(f.env.pool);
    sbufAppendBytesInPlace(reply, "A", 1);
    tunnelPrevDownstreamPayload(f.next, service, reply);
    twfRequire(lineCanStartWork(service, f.mux) && child->child_has_payload_activity &&
                   localidletableTestGetDeadline(child->child_idle_item) > deadline,
               "the first Credit reply failed to extend the service idle deadline");
    lineUnref(service);
    fixtureTeardown(&f);
}

static void caseCreditHandshakeOrder(void)
{
    twfSetCase("Credit Mux orders handshakes before a closing session and can replace a canceled tail");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    muxserver_tstate_t  *ts     = tunnelGetState(f.mux);
    mux_credit_worker_t *worker = &ts->worker_states[0].credit;

    // The peer has not confirmed Close. The 30-second deadline stays
    // behind both new 10-second handshakes, even though it was armed first.
    line_t             *closing = createCreditParent(&f, 1);
    muxserver_lstate_t *parent  = lineGetState(closing, f.mux);
    sendFrame(&f, closing, 1, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxFindChildByConnectionId(parent, 1);
    twfRequire(child != NULL, "missing service for the closing session");
    tunnelCloseFrom(f.next, child->l);
    muxTestSettle();
    requireCreditFrame(&f, 0, 1, kMuxFlagClose, 0);

    line_t             *first  = fixtureCreateParent(&f);
    line_t             *second = fixtureCreateParent(&f);
    muxserver_lstate_t *next   = lineGetState(first, f.mux);
    twfRequire(worker->due_head == next->parent_state->credit && worker->due_tail == parent->parent_state->credit,
               "a handshake waited behind the closing session");
    tunnelCloseFrom(f.prev, closing);
    line_t *last = fixtureCreateParent(&f);

    // Closing a parent cancels just its deadline. Each remaining parent
    // must still become the next one covered by the shared timer.
    tunnelCloseFrom(f.prev, first);
    next = lineGetState(second, f.mux);
    twfRequire(worker->timer && worker->due_head == next->parent_state->credit, "skipped an older handshake");
    tunnelCloseFrom(f.prev, second);
    next = lineGetState(last, f.mux);
    twfRequire(worker->timer && worker->due_head == next->parent_state->credit, "lost the replacement handshake");
    tunnelCloseFrom(f.prev, last);
    twfRequire(! worker->timer && ! worker->due_head && ! worker->due_tail, "last handshake left a timer or parent");
    fixtureTeardown(&f);
}

static void caseCreditRejectionAndReuse(void)
{
    twfSetCase("MuxServer with Credit Mux refuses a fresh Open while retaining its slot for crossed DATA until DONE");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *occupied = createCreditParent(&f, 1);
    line_t             *parent   = createCreditParent(&f, 1);
    muxserver_lstate_t *state    = lineGetState(parent, f.mux);
    sendFrame(&f, occupied, 1, kMuxFlagOpen, 0);
    sendFrame(&f, parent, 1, kMuxFlagOpen, 0);
    requireCreditFrame(&f, 0, 1, kMuxFlagReset, 0);
    sendFrame(&f, parent, 1, kMuxFlagData, 0xab);
    twfRequire(f.trace.next_init == 1 && f.trace.next_payload == 0, "rejected Open reached the service");
    twfRequire(muxChildCount(state) == 0 && muxCreditCount(state->parent_state->credit) == 1,
               "rejected session lost its terminal record or retained a line");
    requirePendingCloses(state, 0);
    sendFrame(&f, parent, 1, kMuxFlagClose, 0);
    twfRequire(f.trace.capture_len >= 2U * kMuxFrameLength, "missing DONE after rejection");
    requireCreditFrame(&f, f.trace.capture_len - kMuxFrameLength, 1, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 1, "slot was refunded before peer DONE");
    sendFrame(&f, parent, 1, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 0, "peer DONE did not reclaim a rejection record");

    line_t *reset = ((muxserver_lstate_t *) lineGetState(occupied, f.mux))->child_next->l;
    lineRef(reset);
    sendFrame(&f, occupied, 1, kMuxFlagReset, 0);
    twfRequire(! lineIsAlive(reset) && reset->aborting && ! f.trace.next_finish,
               "peer Reset was reported as orderly service Finish");
    twfRequireOwnedLineReclaimed(reset, "Credit Reset");
    sendFrame(&f, occupied, 1, kMuxFlagDone, 0);
    sendFrame(&f, parent, 2, kMuxFlagOpen, 0);
    twfRequire(muxChildCount(state) == 1 && f.trace.next_init == 2 && f.trace.next_finish == 0 &&
                   f.trace.prev_finish == 0,
               "aggregate or wire slot unavailable for a fresh CID");
    fixtureTeardown(&f);
}

static line_t *closedDuringCreditInit;

static void replyAndFinishInInit(tunnel_t *next, line_t *child)
{
    muxserver_admission_fixture_t *f = g_server_fixture;
    twfNextInit(next, child);
    sbuf_t *reply = bufferpoolGetSmallBuffer(f->env.pool);
    sbufSetLength(reply, 1);
    sbufWriteUI8(reply, 0x5a);
    tunnelPrevDownstreamPayload(next, child, reply);
    lineRef(child);
    tunnelCloseFrom(next, child);
    closedDuringCreditInit = child;
}

static void caseCreditReplyAndFinishInInit(void)
{
    twfSetCase("MuxServer with Credit Mux retires its line and drains a paused Init reply before Close");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    GSTATE.line_close_timeout_ms = 25;
    muxClockUs                   = __real_getHRTimeUs();
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    tunnelHoldPressure(f.prev, parent, false);
    f.next->fnInitU = replyAndFinishInInit;
    sendFrame(&f, parent, 22, kMuxFlagOpen, 0);
    twfRequire(closedDuringCreditInit != NULL && f.trace.capture_len == 0 && f.trace.next_finish == 0 &&
                   muxChildCount(state) == 0 && muxCreditCount(state->parent_state->credit) == 1,
               "server lost the paused session or reflected Finish");
    twfRequireOwnedLineReclaimed(closedDuringCreditInit, "Credit Mux server child Finish in Init");
    closedDuringCreditInit = NULL;
    // The session has already taken over. Its own deadline still permits Data.
    muxClockUs += GSTATE.line_close_timeout_ms * 1000U;
    tunnelReleaseInput(f.prev, parent, false);
    discard wloopProcessEvents(f.env.loop, 2);
    requireCreditFrame(&f, 0, 22, kMuxFlagData, 1);
    twfRequire(f.capture[kMuxFrameLength] == 0x5a, "staged Init reply was corrupted");
    requireCreditFrame(&f, kMuxFrameLength + 1U, 22, kMuxFlagClose, 0);
    sendFrame(&f, parent, 22, kMuxFlagClose, 0);
    requireCreditFrame(&f, kMuxFrameLength * 2U + 1U, 22, kMuxFlagDone, 0);
    sendFrame(&f, parent, 22, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 0 && f.trace.prev_finish == 0,
               "crossed close failed to retire the session");
    fixtureTeardown(&f);
    muxClockUs = 0;
}

static input_result_t finishBehindCreditResume(tunnel_t *next, line_t *child, input_t *input)
{
    sbuf_t *marker = inputTake(input);
    lineReuseBuffer(child, marker);
    muxserver_admission_fixture_t *f = g_server_fixture;
    // Release the carrier before the service Finish. The closing
    // clock starts now, while the reply is still staged on the linked CID.
    tunnelReleaseInput(f->prev, f->parents[0], false);
    tunnelCloseFrom(next, child);
    muxAdvanceToDeadline(child);
    if (! f->close_case)
        muxClockUs -= 1000;
    return kInputReady;
}

static void caseCreditWriterDeadline(bool expired)
{
    twfSetCase(expired ? "Credit Resume at the service deadline cancels staged Data"
                       : "Credit Resume before the service deadline releases staged Data");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    GSTATE.line_close_timeout_ms = 25;
    line_t             *parent   = createCreditParent(&f, 2);
    muxserver_lstate_t *state    = lineGetState(parent, f.mux);
    sendFrame(&f, parent, 1, kMuxFlagOpen, 0);
    sendFrame(&f, parent, 2, kMuxFlagOpen, 0);
    muxserver_lstate_t *writer = muxFindChildByConnectionId(state, 1);
    twfRequire(writer && muxFindChildByConnectionId(state, 2), "missing writer or sibling");
    line_t *service = writer->l;
    lineRef(service);
    tunnelHoldPressure(f.prev, parent, false);
    f.close_case     = expired;
    sbuf_t *reply    = bufferpoolGetSmallBuffer(f.env.pool);
    sbufAppendBytesInPlace(reply, "A", 1);
    tunnelPrevDownstreamPayload(f.next, service, reply);
    twfRequire(tunnelConsumerPaused(f.next, service, false), "writer did not observe the carrier stall");
    f.next->fnPayloadU = finishBehindCreditResume;
    sbuf_t *marker     = bufferpoolGetSmallBuffer(f.env.pool);
    sbufAppendBytesInPlace(marker, "close", 5);
    tunnelUpstreamPayload(f.next, service, marker);
    f.next->fnPayloadU = twfNextPayload;
    muxTestSettle();
    twfRequire(! lineIsAlive(service) && service->aborting == expired && ! f.trace.next_finish,
               "service deadline gave the wrong close outcome");
    twfRequireOwnedLineReclaimed(service, "Credit service after carrier Resume");
    if (expired)
        requireCreditFrame(&f, 0, 1, kMuxFlagReset, 0);
    else
    {
        requireCreditFrame(&f, 0, 1, kMuxFlagData, 1);
        twfRequire(f.capture[kMuxFrameLength] == 'A', "staged Data changed before the service deadline");
        requireCreditFrame(&f, kMuxFrameLength + 1U, 1, kMuxFlagClose, 0);
    }
    twfRequire(f.trace.capture_len == (expired ? kMuxFrameLength : 2U * kMuxFrameLength + 1U),
               "unexpected bytes after settling the staged reply");
    sendFrame(&f, parent, 1, kMuxFlagClose, 0);
    sendFrame(&f, parent, 1, kMuxFlagDone, 0);
    sendFrame(&f, parent, 2, kMuxFlagData, 0x42);
    twfRequire(f.trace.next_payload_bytes == 1 && muxChildCount(state) == 1 &&
                   muxCreditCount(state->parent_state->credit) == 1 && ! f.trace.prev_finish,
               "settling the writer interrupted a sibling");
    fixtureTeardown(&f);
    muxClockUs = 0;
}

enum
{
    kFirstRequestBytes = 8193
};

static input_result_t checkDetachedFirstRequest(tunnel_t *next, line_t *child, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (twfTrace(next)->next_payload == 0)
        twfRequire(sbufGetLength(buf) == kFirstRequestBytes, "detachment changed the first DATA boundary");
    twfRecordNextPayload(next, child, buf);
    return kInputReady;
}

static void caseCreditDetachedFirstRequest(bool stop)
{
    twfSetCase(stop ? "MuxServer Stop cancels a paused Credit service after carrier loss"
                    : "MuxServer preserves an assembled first request and later packed DATA across parent loss");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, kFirstRequestBytes + 64);
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    sendFrame(&f, parent, 41, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxFindChildByConnectionId(state, 41);
    twfRequire(child != NULL, "server did not open the first request");
    line_t *line = child->l;
    lineRef(line);
    tunnelHoldPressure(f.next, line, true);
    f.next->fnPayloadU = checkDetachedFirstRequest;

    sbuf_t *head = bufferpoolGetLargeBuffer(f.env.pool);
    sbufSetLength(head, kMuxFrameLength + 1U);
    writeFrameHeader(sbufGetMutablePtr(head), kFirstRequestBytes, kMuxFlagData, 41);
    sbufGetMutablePtr(head)[kMuxFrameLength] = 0x11;
    tunnelNextUpstreamPayload(f.prev, parent, head);
    twfRequire(child->child_has_payload_activity && f.trace.next_payload == 0,
               "partial first request was delivered early or missed its idle refresh");
    sbuf_t *tail = bufferpoolGetLargeBuffer(f.env.pool);
    memorySet(sbufAppendSpaceInPlace(tail, kFirstRequestBytes - 1U), 0x22, kFirstRequestBytes - 1U);
    tunnelNextUpstreamPayload(f.prev, parent, tail);
    sendFrame(&f, parent, 41, kMuxFlagData, 0x33);
    tunnelCloseFrom(f.prev, parent);
    muxserver_tstate_t *ts       = tunnelGetState(f.mux);
    mux_detached_t     *detached = &ts->worker_states[0].credit.detached;
    twfRequire(lineIsAlive(line) && child->packed.budget == &detached->budget && child->detached_blocked &&
                   ! child->deferred_close.line && ! f.trace.next_payload,
               "parent loss discarded or prematurely flushed queued input");
    if (stop)
    {
        muxTestStopWorker(f.mux, &f.env.worker);
        twfRequire(line->aborting && ! f.trace.next_payload && ! f.trace.next_finish,
                   "worker Stop delivered a paused request or reported successful Finish");
    }
    else
    {
        f.trace.capture_len = 0;
        tunnelReleaseInput(f.next, line, true);
        muxTestSettle();
        twfRequire(f.trace.next_finish == 1 && f.trace.capture_len == kFirstRequestBytes + 1U && f.capture[0] == 0x11 &&
                       f.capture[kFirstRequestBytes] == 0x33,
                   "detached stream lost bytes, submitted feedback or missed Finish");
        for (size_t i = 1; i < kFirstRequestBytes; ++i)
            twfRequire(f.capture[i] == 0x22, "detached first frame was corrupted");
    }
    twfRequireOwnedLineReclaimed(line, "detached Credit Mux service");
    twfRequire(! detached->blocked_count && ! detached->blocked_charge &&
                   ! bufferbudgetGetUsage(&detached->budget).charge,
               "detached service retained a worker charge");
    fixtureTeardown(&f);
}

static input_result_t pauseInCreditHandoff(tunnel_t *next, line_t *child, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(next, child, buf);
    tunnelHoldPressure(next, child, true);
    return kInputReady;
}

static void caseCreditDetachedSiblings(bool pause_during_handoff)
{
    twfSetCase(pause_during_handoff ? "Credit Mux schedules Abort when a detached handoff reaches the blocked limit"
                                    : "Credit Mux rejects renewed pressure at the blocked limit before the first turn");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    muxserver_tstate_t *ts           = tunnelGetState(f.mux);
    mux_detached_t     *detached     = &ts->worker_states[0].credit.detached;
    ts->limits.detached_buffer_limit = 0;
    ts->limits.detached_child_limit  = 2;
    const uint64_t reservation       = (uint64_t) ts->limits.parent_buffer_limit + ts->limits.parent_write_limit;
    muxMemoryBudgetInit(&ts->memory_budget, reservation, ts->limits.parent_buffer_limit, ts->limits.parent_write_limit);
    line_t             *parent = createCreditParent(&f, 2);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    sendFrame(&f, parent, 1, kMuxFlagOpen, 0);
    sendFrame(&f, parent, 2, kMuxFlagOpen, 0);
    muxserver_lstate_t *data  = muxFindChildByConnectionId(state, 1);
    muxserver_lstate_t *empty = muxFindChildByConnectionId(state, 2);
    twfRequire(data && empty, "server did not open both siblings");
    line_t *writer = data->l;
    line_t *idle   = empty->l;
    lineRef(writer);
    lineRef(idle);
    tunnelHoldPressure(f.next, writer, true);
    sendFrame(&f, parent, 1, kMuxFlagData, 0x71);
    sendFrame(&f, parent, 1, kMuxFlagData, 0x72);
    const size_t charge = bufferqueueGetCharge(&data->packed);
    tunnelCloseFrom(f.prev, parent);
    twfRequire(! lineIsAlive(parent) && lineCanStartWork(writer, f.mux) && lineCanStartWork(idle, f.mux) &&
                   data->packed.budget == &detached->budget && empty->packed.budget == &detached->budget && charge &&
                   detached->blocked_count == 1 && detached->blocked_charge == charge &&
                   atomicLoadRelaxed(&ts->live_children_count) == 2,
               "parent loss did not transfer both service queues before the deferred turn");

    // Let pressure change on both services before the deferred close queue runs.
    tunnelReleaseInput(f.next, writer, true);
    twfRequire(! detached->blocked_count && ! detached->blocked_charge && data->packed.budget == &detached->budget &&
                   bufferbudgetGetUsage(&detached->budget).charge == charge &&
                   atomicLoadU64Relaxed(&ts->memory_budget.used) == charge,
               "making the packed queue writable moved or released its storage");
    tunnelHoldPressure(f.next, idle, true);
    twfRequire(empty->detached_blocked && detached->blocked_count == 1 && ! detached->blocked_charge,
               "an empty paused service should consume exactly one blocked slot");

    // A pressure change can find a scheduled close or happen inside delivery
    // after the FIFO released that entry. Both paths must abort only the writer.
    if (pause_during_handoff)
        f.next->fnPayloadU = pauseInCreditHandoff;
    else
        tunnelHoldPressure(f.next, writer, true);
    muxTestSettle();
    twfRequire(writer->aborting && lineIsAlive(idle) && f.trace.next_payload == (unsigned) pause_during_handoff &&
                   ! f.trace.next_finish && atomicLoadRelaxed(&ts->live_children_count) == 1 &&
                   detached->blocked_count == 1 && ! bufferbudgetGetUsage(&detached->budget).charge &&
                   ! atomicLoadU64Relaxed(&ts->memory_budget.used),
               "quota rejection leaked retained data or retired the wrong service");
    twfRequireOwnedLineReclaimed(writer, "quota-rejected Credit service");
    tunnelReleaseInput(f.next, idle, true);
    muxTestSettle();
    twfRequire(f.trace.next_finish == 1 && ! detached->blocked_count && ! atomicLoadRelaxed(&ts->live_children_count),
               "the empty sibling did not release its quota and service reservation on Resume");
    twfRequireOwnedLineReclaimed(idle, "empty paused Credit service");
    fixtureTeardown(&f);
}

static input_result_t checkCreditSiblingRequest(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t                   *buf   = inputTake(input);
    const muxserver_lstate_t *child = lineGetState(line, g_server_fixture->mux);
    twfRequire(child->connection_id == 12 && sbufGetLength(buf) == 3 &&
                   memoryCompare(sbufGetRawPtr(buf), "ok!", 3) == 0,
               "discarded first-frame bytes reached a service or corrupted the sibling request");
    ++twfTrace(next)->next_payload;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static input_result_t expireDuringFirstRequest(tunnel_t *next, line_t *child, input_t *input)
{
    sbuf_t *marker = inputTake(input);
    lineReuseBuffer(child, marker);
    muxserver_admission_fixture_t *f = g_server_fixture;
    // The carrier sees one more byte when its child has already expired.
    // Removing the held prefix changes how much of this frame remains.
    sbuf_t *part = bufferpoolGetSmallBuffer(f->env.pool);
    sbufAppendBytesInPlace(part, "d", 1);
    tunnelNextUpstreamPayload(f->prev, f->parents[0], part);
    tunnelCloseFrom(next, child);
    muxAdvanceToDeadline(child);
    return kInputReady;
}

static void caseCreditFinishDuringFirstRequest(bool expire)
{
    twfSetCase(
        expire
            ? "Credit Mux child expiry during incomplete first Data preserves the next sibling frame"
            : "MuxServer with Credit Mux detaches during incomplete first DATA and preserves the next sibling frame");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *parent = createCreditParent(&f, 2);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    f.next->fnPayloadU         = checkCreditSiblingRequest;
    sendFrame(&f, parent, 11, kMuxFlagOpen, 0);
    sendFrame(&f, parent, 12, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxFindChildByConnectionId(state, 11);
    twfRequire(child != NULL && muxChildCount(state) == 2, "server did not admit both siblings");

    sbuf_t *head = bufferpoolGetSmallBuffer(f.env.pool);
    writeFrameHeader(sbufAppendSpaceInPlace(head, kMuxFrameLength), 10, kMuxFlagData, 11);
    sbufAppendBytesInPlace(head, "abc", 3);
    tunnelNextUpstreamPayload(f.prev, parent, head);
    twfRequire(child->child_has_payload_activity && ! f.trace.next_payload, "expected a pending first DATA");
    line_t *line = child->l;
    lineRef(line);
    if (expire)
    {
        GSTATE.line_close_timeout_ms = 25;
        f.next->fnPayloadU           = expireDuringFirstRequest;
        sbuf_t *marker               = bufferpoolGetSmallBuffer(f.env.pool);
        sbufAppendBytesInPlace(marker, "expire", 6);
        tunnelUpstreamPayload(f.next, line, marker);
        f.next->fnPayloadU = checkCreditSiblingRequest;
        twfRequire(line->aborting, "late input did not retire the expired service");
    }
    else
        tunnelCloseFrom(f.next, line);
    twfRequireOwnedLineReclaimed(line, "Finish during incomplete first DATA");
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 2 && muxChildCount(state) == 1,
               "service detachment removed the wire record for the unfinished frame");
    if (tunnelInputBytes(f.mux, parent, true))
    {
        for (size_t i = 0; i + kMuxFrameLength <= f.trace.capture_len; i += kMuxFrameLength)
            twfRequire(f.capture[i + 3] != kMuxFlagRelease, "published credit for bytes still in the decoder");
    }

    sbuf_t *tail = bufferpoolGetSmallBuffer(f.env.pool);
    sbufAppendBytesInPlace(tail, expire ? "efghij" : "defghij", expire ? 6 : 7);
    writeFrameHeader(sbufAppendSpaceInPlace(tail, kMuxFrameLength), 3, kMuxFlagData, 12);
    sbufAppendBytesInPlace(tail, "ok!", 3);
    tunnelNextUpstreamPayload(f.prev, parent, tail);
    muxTestSettle();
    twfRequire(f.trace.next_payload == 1 && f.trace.prev_finish == 0, "sibling request was stranded or repeated");
    sendFrame(&f, parent, 11, kMuxFlagClose, 0);
    sendFrame(&f, parent, 11, kMuxFlagDone, 0);
    twfRequire(f.trace.prev_finish == 0 && f.trace.next_finish == 0 &&
                   muxCreditCount(state->parent_state->credit) == 1 && muxFindChildByConnectionId(state, 12) != NULL,
               "retiring the incomplete frame affected its sibling");
    fixtureTeardown(&f);
    muxClockUs = 0;
}

static void caseCreditPeerCloseAfterBlockedHandoff(void)
{
    twfSetCase(
        "MuxServer with Credit Mux waits for the destination Resume even when a blocked handoff emptied the queue");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    sendFrame(&f, parent, 17, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxFindChildByConnectionId(state, 17);
    twfRequire(child != NULL, "server did not admit the peer-close child");
    line_t *line = child->l;
    lineRef(line);
    f.next->fnPayloadU = pauseInCreditHandoff;
    sendFrame(&f, parent, 17, kMuxFlagData, 0x41);
    sendFrame(&f, parent, 17, kMuxFlagClose, 0);
    twfRequire(lineIsAlive(line) && f.trace.next_finish == 0 && f.trace.next_payload == 1,
               "peer Close overtook a blocked service write");
    tunnelReleaseInput(f.next, line, true);
    muxTestSettle();
    twfRequire(! lineIsAlive(line) && f.trace.next_finish == 1, "destination Resume stranded a peer Close");
    twfRequireOwnedLineReclaimed(line, "Credit Mux peer Close after Resume");
    sendFrame(&f, parent, 17, kMuxFlagDone, 0);
    twfRequire(f.trace.prev_finish == 0 && muxCreditCount(state->parent_state->credit) == 0,
               "Credit Mux peer Close left a wire session after DONE");
    fixtureTeardown(&f);
}

static void caseCreditWorkerStopsBeforeParent(void)
{
    twfSetCase(
        "MuxServer with Credit Mux quiesces deadlines and settles both blocked directions before the borrowed parent");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    muxserver_tstate_t *ts     = tunnelGetState(f.mux);
    sendFrame(&f, parent, 3, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxFindChildByConnectionId(state, 3);
    twfRequire(child != NULL, "server failed to open the worker-stop test child");
    line_t *line = child->l;
    lineRef(line);
    tunnelHoldPressure(f.prev, parent, false);
    tunnelHoldPressure(f.next, line, true);
    sendFrame(&f, parent, 3, kMuxFlagData, 0xee);
    twfRequire(child->child_has_payload_activity && bufferqueueGetLength(&child->packed) == 1,
               "blocked DATA lost idle activity or receive ownership");
    sbuf_t *reply = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(reply, 1);
    sbufWriteUI8(reply, 0xff);
    tunnelPrevDownstreamPayload(f.next, line, reply);

    muxTestStopWorker(f.mux, &f.env.worker);
    twfRequire(! lineIsAlive(line) && line->aborting && lineIsAlive(parent) && ! f.trace.next_finish &&
                   ! f.trace.prev_finish,
               "worker stop failed to settle only its owned line");
    twfRequireLineStateZeroed(line, f.mux, "server retained state after worker stop");
    twfRequireOwnedLineReclaimed(line, "Credit Mux worker stop");
    twfRequire(muxChildCount(state) == 0 && muxCreditCount(state->parent_state->credit) == 0 &&
                   f.trace.capture_len == 0 && ts->worker_states[0].credit.timer == NULL,
               "server resumed traffic or retained a timer after worker stop");
    tunnelFailLine(f.prev, parent);
    twfRequire(ts->worker_states[0].credit.parents == NULL, "server retained a Credit Mux parent after owner drain");
    fixtureTeardown(&f);
}
