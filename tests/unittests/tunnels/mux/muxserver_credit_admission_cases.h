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
    ts->max_children                      = slots;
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
        muxserverTunnelUpStreamPayload(fixture->mux, parent, buf);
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
    twfRequire(state->children_count == 0 && muxCreditCount(state->parent_state->credit) == 1,
               "rejected session lost its terminal record or retained a line");
    sendFrame(&f, parent, 1, kMuxFlagClose, 0);
    twfRequire(f.trace.capture_len >= 2U * kMuxFrameLength, "missing DONE after rejection");
    requireCreditFrame(&f, f.trace.capture_len - kMuxFrameLength, 1, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 1, "slot was refunded before peer DONE");
    sendFrame(&f, parent, 1, kMuxFlagDone, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 0, "peer DONE did not reclaim a rejection record");

    sendFrame(&f, occupied, 1, kMuxFlagReset, 0);
    sendFrame(&f, occupied, 1, kMuxFlagDone, 0);
    sendFrame(&f, parent, 2, kMuxFlagOpen, 0);
    twfRequire(state->children_count == 1 && f.trace.next_init == 2 && f.trace.next_finish == 1 &&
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
    muxserverTunnelDownStreamPayload(f->mux, child, reply);
    twfRunOwnerFinish(f->mux, child, muxserverTunnelDownStreamFinish, "Credit Mux server child Finish in Init");
    closedDuringCreditInit = child;
}

static void caseCreditReplyAndFinishInInit(void)
{
    twfSetCase("MuxServer with Credit Mux destroys its line synchronously and drains a paused Init reply before Close");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    muxserverTunnelUpStreamPause(f.mux, parent);
    f.next->fnInitU = replyAndFinishInInit;
    sendFrame(&f, parent, 22, kMuxFlagOpen, 0);
    twfRequire(closedDuringCreditInit != NULL && f.trace.capture_len == 0 && f.trace.next_finish == 0 &&
                   state->children_count == 0 && muxCreditCount(state->parent_state->credit) == 1,
               "server lost the paused session or reflected Finish");
    twfRequireOwnedLineReclaimed(closedDuringCreditInit, "Credit Mux server child Finish in Init");
    closedDuringCreditInit = NULL;
    muxserverTunnelUpStreamResume(f.mux, parent);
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
}

enum
{
    kFirstRequestBytes = 8193
};

static void checkDetachedFirstRequest(tunnel_t *next, line_t *child, sbuf_t *buf)
{
    if (twfTrace(next)->next_payload == 0)
        twfRequire(sbufGetLength(buf) == kFirstRequestBytes, "detachment changed the first DATA boundary");
    twfNextPayload(next, child, buf);
}

static void caseCreditDetachedFirstRequest(void)
{
    twfSetCase(
        "MuxServer with Credit Mux preserves an assembled first request and later packed DATA across parent loss");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, kFirstRequestBytes + 64);
    line_t             *parent = createCreditParent(&f, 1);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    sendFrame(&f, parent, 41, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxserverFindChildByConnectionId(state, 41);
    twfRequire(child != NULL, "server did not open the first request");
    line_t *line = child->l;
    lineRef(line);
    muxserverTunnelDownStreamPause(f.mux, line);
    f.next->fnPayloadU = checkDetachedFirstRequest;

    sbuf_t *head = bufferpoolGetLargeBuffer(f.env.pool);
    sbufSetLength(head, kMuxFrameLength + 1U);
    writeFrameHeader(sbufGetMutablePtr(head), kFirstRequestBytes, kMuxFlagData, 41);
    sbufGetMutablePtr(head)[kMuxFrameLength] = 0x11;
    muxserverTunnelUpStreamPayload(f.mux, parent, head);
    twfRequire(child->child_has_payload_activity && f.trace.next_payload == 0,
               "partial first request was delivered early or missed its idle refresh");
    sbuf_t *tail = bufferpoolGetLargeBuffer(f.env.pool);
    memorySet(sbufAppendSpaceInPlace(tail, kFirstRequestBytes - 1U), 0x22, kFirstRequestBytes - 1U);
    muxserverTunnelUpStreamPayload(f.mux, parent, tail);
    sendFrame(&f, parent, 41, kMuxFlagData, 0x33);
    muxserverTunnelUpStreamFinish(f.mux, parent);
    twfRequire(lineIsAlive(line) && child->detached_registered && f.trace.next_payload == 0,
               "parent loss discarded or prematurely flushed queued input");
    f.trace.capture_len = 0;
    muxserverTunnelDownStreamResume(f.mux, line);
    twfRequire(! lineIsAlive(line) && f.trace.next_finish == 1, "detached service survived the drain");
    twfRequireOwnedLineReclaimed(line, "detached Credit Mux service");
    twfRequire(f.trace.capture_len == kFirstRequestBytes + 1U && f.capture[0] == 0x11 &&
                   f.capture[kFirstRequestBytes] == 0x33,
               "detached stream lost bytes or submitted feedback");
    for (size_t i = 1; i < kFirstRequestBytes; ++i)
        twfRequire(f.capture[i] == 0x22, "detached first frame was corrupted");
    fixtureTeardown(&f);
}

static void checkCreditSiblingRequest(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    const muxserver_lstate_t *child = lineGetState(line, g_server_fixture->mux);
    twfRequire(child->connection_id == 12 && sbufGetLength(buf) == 3 &&
                   memoryCompare(sbufGetRawPtr(buf), "ok!", 3) == 0,
               "discarded first-frame bytes reached a service or corrupted the sibling request");
    ++twfTrace(next)->next_payload;
    lineReuseBuffer(line, buf);
}

static void caseCreditFinishDuringFirstRequest(void)
{
    twfSetCase("MuxServer with Credit Mux detaches during incomplete first DATA and preserves the next sibling frame");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    line_t             *parent = createCreditParent(&f, 2);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    f.next->fnPayloadU         = checkCreditSiblingRequest;
    sendFrame(&f, parent, 11, kMuxFlagOpen, 0);
    sendFrame(&f, parent, 12, kMuxFlagOpen, 0);
    muxserver_lstate_t *child = muxserverFindChildByConnectionId(state, 11);
    twfRequire(child != NULL && state->children_count == 2, "server did not admit both siblings");

    sbuf_t *head = bufferpoolGetSmallBuffer(f.env.pool);
    writeFrameHeader(sbufAppendSpaceInPlace(head, kMuxFrameLength), 10, kMuxFlagData, 11);
    sbufAppendBytesInPlace(head, "abc", 3);
    muxserverTunnelUpStreamPayload(f.mux, parent, head);
    twfRequire(child->child_has_payload_activity && ! f.trace.next_payload, "expected a pending first DATA");
    line_t *line = child->l;
    twfRunOwnerFinish(f.mux, line, muxserverTunnelDownStreamFinish, "Finish during incomplete first DATA");
    twfRequireOwnedLineReclaimed(line, "Finish during incomplete first DATA");
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(muxCreditCount(state->parent_state->credit) == 2 && state->children_count == 1,
               "service detachment removed the wire record for the unfinished frame");
    if (splicestreamBodyBytes(state->parent_state->read_stream))
    {
        for (size_t i = 0; i + kMuxFrameLength <= f.trace.capture_len; i += kMuxFrameLength)
            twfRequire(f.capture[i + 3] != kMuxFlagRelease, "published credit for bytes still in the decoder");
    }

    sbuf_t *tail = bufferpoolGetSmallBuffer(f.env.pool);
    sbufAppendBytesInPlace(tail, "defghij", 7);
    writeFrameHeader(sbufAppendSpaceInPlace(tail, kMuxFrameLength), 3, kMuxFlagData, 12);
    sbufAppendBytesInPlace(tail, "ok!", 3);
    muxserverTunnelUpStreamPayload(f.mux, parent, tail);
    twfRequire(f.trace.next_payload == 1 && f.trace.prev_finish == 0, "sibling request was stranded or repeated");
    sendFrame(&f, parent, 11, kMuxFlagClose, 0);
    sendFrame(&f, parent, 11, kMuxFlagDone, 0);
    twfRequire(f.trace.prev_finish == 0 && f.trace.next_finish == 0 &&
                   muxCreditCount(state->parent_state->credit) == 1 &&
                   muxserverFindChildByConnectionId(state, 12) != NULL,
               "retiring the incomplete frame affected its sibling");
    fixtureTeardown(&f);
}

static void pauseInCreditHandoff(tunnel_t *next, line_t *child, sbuf_t *buf)
{
    twfNextPayload(next, child, buf);
    muxserverTunnelDownStreamPause(g_server_fixture->mux, child);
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
    muxserver_lstate_t *child = muxserverFindChildByConnectionId(state, 17);
    twfRequire(child != NULL, "server did not admit the peer-close child");
    line_t *line = child->l;
    lineRef(line);
    f.next->fnPayloadU = pauseInCreditHandoff;
    sendFrame(&f, parent, 17, kMuxFlagData, 0x41);
    sendFrame(&f, parent, 17, kMuxFlagClose, 0);
    twfRequire(lineIsAlive(line) && f.trace.next_finish == 0 && f.trace.next_payload == 1,
               "peer Close overtook a blocked service write");
    muxserverTunnelDownStreamResume(f.mux, line);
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
    muxserver_lstate_t *child = muxserverFindChildByConnectionId(state, 3);
    twfRequire(child != NULL, "server failed to open the worker-stop test child");
    line_t *line = child->l;
    lineRef(line);
    muxserverTunnelUpStreamPause(f.mux, parent);
    muxserverTunnelDownStreamPause(f.mux, line);
    sendFrame(&f, parent, 3, kMuxFlagData, 0xee);
    twfRequire(child->child_has_payload_activity && bufferqueueGetLength(&child->pending_child_data) == 1,
               "blocked DATA lost idle activity or receive ownership");
    sbuf_t *reply = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(reply, 1);
    sbufWriteUI8(reply, 0xff);
    muxserverTunnelDownStreamPayload(f.mux, line, reply);

    muxserverTunnelOnWorkerQuiesce(f.mux, 0, wwLifecycleProcessShutdown());
    muxserverTunnelOnWorkerStop(f.mux, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(line) && lineIsAlive(parent) && f.trace.next_finish == 1 && f.trace.prev_finish == 0,
               "worker stop failed to settle only its owned line");
    twfRequireLineStateZeroed(line, f.mux, "server retained state after worker stop");
    twfRequireOwnedLineReclaimed(line, "Credit Mux worker stop");
    twfRequire(state->children_count == 0 && muxCreditCount(state->parent_state->credit) == 0 &&
                   f.trace.capture_len == 0 && ts->worker_states[0].credit.timer == NULL,
               "server resumed traffic or retained a timer after worker stop");
    muxserverTunnelUpStreamFinish(f.mux, parent);
    twfRequire(ts->worker_states[0].credit.parents == NULL, "server retained a Credit Mux parent after final Finish");
    fixtureTeardown(&f);
}
