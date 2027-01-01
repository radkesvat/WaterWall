/*
 * Included by muxclient_capacity_dispatch_test.c. These cases use real
 * MuxClient parents and an independent peer represented by injected frames.
 * The application owns the observed child lines through final retirement.
 */

#include "MuxCommon/credit/packed.h"

static void creditClientReply(muxclient_capacity_fixture_t *f, line_t *parent, uint32_t slots)
{
    const mux_credit_params_t offer = {.slots  = slots,
                                       .floor  = kMuxCreditFloor,
                                       .child  = kMuxMaxDataFrameLength,
                                       .parent = 2 * kMuxMaxDataFrameLength};
    uint8_t                   bytes[kMuxCreditPrefaceLength];
    muxEncodeCreditPreface(bytes, &offer);
    for (size_t i = 0; i < sizeof(bytes); ++i)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(f->env.pool);
        sbufSetLength(buf, 1);
        sbufGetMutablePtr(buf)[0] = bytes[i];
        tunnelPrevDownstreamPayload(f->next, parent, buf);
        twfRequire(lineIsAlive(parent), "split Credit Mux handshake closed its parent");
    }
}

static void caseCreditPendingSelection(uint8_t mode, bool retire_health)
{
    twfSetCase("a closing Credit Mux session occupies its slot through peer DONE");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, mode, mode == kConcurrencyModeFixedConnectionsCount ? 1 : 0);
    f.prev->fnFinishD               = shutdownSourceFinish;
    muxclient_tstate_t *ts          = tunnelGetState(f.mux);
    ts->flow_control                = kMuxCredit;
    ts->concurrency_capacity        = 1;
    ts->keepalive                   = retire_health;
    ts->ping_interval_ms            = 10000;
    ts->pong_timeout_ms             = 1000;
    line_t             *child       = fixtureOpenChild(&f);
    muxclient_lstate_t *application = lineGetState(child, f.mux);
    muxclient_lstate_t *parent      = application->parent;
    line_t             *carrier     = parent->l;
    lineRef(carrier);
    const mux_cid_t cid = application->connection_id;
    twfRequire(f.trace.next_payload_bytes == kMuxCreditPrefaceLength && tunnelConsumerPaused(f.prev, child, true),
               "pending handshake did not submit the preface and throttle the producer");
    healthSend(&f, child);
    twfRequire(f.trace.next_payload_bytes == kMuxCreditPrefaceLength, "pending DATA escaped before negotiation");
    creditClientReply(&f, carrier, mode == kConcurrencyModeFixedConnectionsCount ? 1U : 4U);
    twfRequire(! tunnelConsumerPaused(f.prev, child, true) &&
                   f.trace.next_payload_bytes == kMuxCreditPrefaceLength + 2 * kMuxFrameLength + 4,
               "negotiation did not drain pending Open and DATA");
    fixtureFinishChild(&f, child);
    twfRequireLineStateZeroed(child, f.mux, "Credit Mux kept a borrowed application for terminal work");
    discard wloopProcessEvents(f.env.loop, 1);
    discard wloopProcessEvents(f.env.loop, 1);
    twfRequire(lineIsAlive(carrier) && muxChildCount(parent) == 0 && muxCreditCount(parent->parent_state->credit) == 1,
               "closing session vanished before peer confirmation");
    if (mode == kConcurrencyModeTimer)
    {
        parent->creation_epoch   = 0;
        ts->concurrency_duration = 1;
    }
    if (retire_health)
    {
        healthStartPing(&f, parent);
        healthTime(&f, parent->parent_state->ping_sent_at_ms + ts->pong_timeout_ms + 1U);
    }
    const bool reusable = mode == kConcurrencyModeFixedConnectionsCount && ! retire_health;
    line_t    *another  = fixtureOpenChild(&f);
    if (reusable)
        twfRequire(! lineIsAlive(another), "fixed selection ignored the pending session at negotiated capacity");
    else
        twfRequire(lineIsAlive(another) && ((muxclient_lstate_t *) lineGetState(another, f.mux))->parent != parent &&
                       parent->selection_retired && lineIsAlive(carrier),
                   "rotation lost terminal work or attached to the retired parent");
    sendParentFrame(&f, carrier, cid, kMuxFlagClose, 0);
    twfRequire(lineIsAlive(carrier), "peer Close released the slot before DONE");
    sendParentFrame(&f, carrier, cid, kMuxFlagDone, 0);
    twfRequire(lineIsAlive(carrier) == reusable, "terminal confirmation made the wrong retirement decision");
    if (reusable)
    {
        line_t             *next       = fixtureOpenChild(&f);
        muxclient_lstate_t *next_state = lineGetState(next, f.mux);
        twfRequire(next_state->parent == parent && next_state->connection_id > cid &&
                       muxCreditCount(parent->parent_state->credit) == 1,
                   "the confirmed slot did not accept a fresh CID");
    }
    lineUnref(carrier);
    fixtureTeardown(&f);
}

static void caseCreditSmallerPeer(void)
{
    twfSetCase("a smaller offer rejects only excess unopened children and sends no stray Open");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    f.prev->fnFinishD           = shutdownSourceFinish;
    muxclient_tstate_t *ts      = tunnelGetState(f.mux);
    ts->flow_control            = kMuxCredit;
    line_t             *a       = fixtureOpenChild(&f);
    line_t             *b       = fixtureOpenChild(&f);
    muxclient_lstate_t *parent  = ((muxclient_lstate_t *) lineGetState(a, f.mux))->parent;
    line_t             *carrier = parent->l;
    lineRef(carrier);
    healthSend(&f, a);
    healthSend(&f, b);
    twfRequire(f.trace.next_payload_bytes == kMuxCreditPrefaceLength &&
                   muxCreditCount(parent->parent_state->credit) == 2,
               "pending attachments did not stay behind the handshake");
    creditClientReply(&f, carrier, 1);
    discard wloopProcessEvents(f.env.loop, 1);
    twfRequire(lineIsAlive(a) != lineIsAlive(b) && (lineIsAlive(a) ? b : a)->aborting && ! f.trace.prev_finish &&
                   muxChildCount(parent) == 1 && muxCreditCount(parent->parent_state->credit) == 1 &&
                   f.trace.next_payload_bytes == kMuxCreditPrefaceLength + 2 * kMuxFrameLength + 4,
               "excess pending attachment leaked into the wire or was not settled exactly once");
    lineUnref(carrier);
    fixtureTeardown(&f);
}

static input_result_t creditClientPauseDuringSelection(tunnel_t *next, line_t *carrier, input_t *input)
{
    sbuf_t                       *buf = inputTake(input);
    muxclient_capacity_fixture_t *f = g_client_fixture;
    twfRecordNextPayload(next, carrier, buf);
    if (f->trace.next_payload == 1)
    {
        tunnelHoldPressure(f->prev, f->children[0], false);
        creditClientReply(f, carrier, 1);
    }
    else if (f->trace.next_payload == 2)
    {
        muxclient_lstate_t *child = lineGetState(f->children[0], f->mux);
        sendParentFrame(f, carrier, child->connection_id, kMuxFlagData, 0x86);
    }
    return kInputReady;
}

static void creditClientSendInEst(tunnel_t *prev, line_t *child)
{
    twfPrevEst(prev, child);
    healthSend(g_client_fixture, child);
}

static void caseCreditEarlyPause(bool lose_parent)
{
    twfSetCase(lose_parent ? "Credit Mux rejects a paused reply at the exact detached charge limit"
                           : "a Pause during parent selection covers a synchronous reply to the first Est write");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->flow_control       = kMuxCredit;
    if (lose_parent)
    {
        size_t charge;
        twfRequire(muxPackedCharge(kMuxPackedBlockBytes, bufferpoolGetLargeBufferPadding(f.env.pool), &charge) &&
                       charge <= UINT32_MAX,
                   "cannot represent one packed block");
        ts->limits.detached_buffer_limit = (uint32_t) charge;
        ts->limits.detached_child_limit  = 0;
    }
    f.next->fnPayloadU        = creditClientPauseDuringSelection;
    f.prev->fnEstD            = creditClientSendInEst;
    line_t             *child = fixtureOpenChild(&f);
    muxclient_lstate_t *state = lineGetState(child, f.mux);
    twfRequire(lineIsAlive(child) && f.trace.prev_est == 1 && f.trace.prev_payload == 0 &&
                   tunnelConsumerPaused(f.mux, child, false) && bufferqueueGetLength(&state->packed) == 1,
               "synchronous DATA bypassed a Pause received during selection");
    if (lose_parent)
    {
        twfRequire(bufferqueueGetCharge(&state->packed) == ts->limits.detached_buffer_limit,
                   "the paused reply did not reach the exact detached charge limit");
        tunnelCloseFrom(f.next, state->parent->l);
        muxTestSettle();
        twfRequire(! lineIsAlive(child) && child->aborting && ! f.trace.prev_payload && ! f.trace.prev_finish,
                   "the detached charge limit admitted or cleanly closed the blocked reply");
    }
    else
    {
        tunnelReleaseInput(f.prev, child, false);
        muxTestSettle();
        twfRequire(f.trace.prev_payload_bytes == 1 && bufferqueueGetLength(&state->packed) == 0,
                   "Resume did not settle the paused early reply");
    }
    fixtureTeardown(&f);
}
