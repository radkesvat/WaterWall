/*
 * Covers: MuxClient Ping/Pong parent health, rendezvous selection, and soft retirement.
 * Setup: Included by muxclient_capacity_dispatch_test.c; real owner-worker state,
 * owned parents, borrowed children, and explicit monotonic/wall-clock values.
 * Expiry is invoked through the existing idle-table test seam; logical deadline
 * checks do not measure real timer wakeup precision or performance.
 * CTest: waterwall.muxclient_capacity_dispatch_unit
 */
#if WW_HAVE_SPLICE
#include <fcntl.h>
#include <unistd.h>
#endif

static void healthTime(muxclient_capacity_fixture_t *f, uint64_t milliseconds)
{
    muxclient_tstate_t *ts = tunnelGetState(f->mux);
    /* Cold timer creation refreshes the loop clock. Install it before setting
     * deterministic time; separate lifecycle cases exercise lazy creation. */
    if (ts->keepalive && ts->worker_states[0].keepalive_table == NULL)
        ts->worker_states[0].keepalive_table = localIdleTableCreate(f->env.loop);
    f->env.loop->cur_hrtime = milliseconds * 1000U;
}

static void healthTick(tunnel_t *t)
{
    muxclient_tstate_t *ts    = tunnelGetState(t);
    local_idle_table_t *table = ts->worker_states[0].keepalive_table;
    if (table != NULL && ! localidletableTestIsQuiesced(table))
        localidletableTestRunExpiry(table);
}

static void healthSend(muxclient_capacity_fixture_t *f, line_t *child)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(f->env.pool);
    sbufSetLength(buf, 4);
    sbufWrite(buf, "data", 4);
    tunnelNextUpstreamPayload(f->prev, child, buf);
}

static line_t *healthProbe(muxclient_capacity_fixture_t *f)
{
    f->trace.len              = 0;
    line_t             *child = fixtureOpenChild(f);
    muxclient_lstate_t *ls    = lineGetState(child, f->mux);
    twfRequire(ls->parent != NULL, "health probe was refused");
    line_t *parent = ls->parent->l;
    // Arming the worker's closing table updates the cached loop clock.
    const uint64_t saved_time = f->env.loop->cur_hrtime;
    fixtureFinishChild(f, child);
    f->env.loop->cur_hrtime = saved_time;
    return parent;
}

/* Selection fixtures start with an already confirmed peer. Protocol discovery is tested separately. */
static void healthStartPing(muxclient_capacity_fixture_t *f, muxclient_lstate_t *parent)
{
    tunnelPrevDownstreamEst(f->next, parent->l);
    muxclientDisarmKeepalive(parent);
    parent->parent_state->peer_keepalive  = true;
    parent->parent_state->next_ping_at_ms = wloopNowMonotonicMS(f->env.loop);
    muxclientArmKeepalive(f->mux, parent);
    healthTick(f->mux);
    twfRequire(parent->parent_state->awaiting_pong, "probe was not sent");
}

static input_result_t healthTickDuringWrite(tunnel_t *next, line_t *parent_l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(next, parent_l, buf);
    healthTick(g_client_fixture->mux);
    muxclient_lstate_t *parent = lineGetState(parent_l, g_client_fixture->mux);
    twfRequire(! parent->parent_state->awaiting_pong,
               "reentrant timer started a deadline for a probe behind an active output callback");
    return kInputReady;
}

static void caseParentFirstProbeWaitsForInterval(void)
{
    twfSetCase("first probe waits a full interval after Est without stalling the parent");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 10000;
    ts->pong_timeout_ms    = 1000;
    healthTime(&f, 1000);
    line_t                   *child  = fixtureOpenChild(&f);
    muxclient_lstate_t       *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    muxclient_parent_state_t *state  = parent->parent_state;
    healthTime(&f, 100000);
    healthTick(f.mux);
    twfRequire(! state->transport_established && ! state->awaiting_pong, "first probe ran before transport Est");
    tunnelPrevDownstreamEst(f.next, parent->l);
    healthTick(f.mux);
    twfRequire(state->transport_established && state->ping_token == 0 && ! state->awaiting_pong,
               "Est failed to establish the parent or triggered an immediate first probe");
    healthTime(&f, 105000);
    twfRequire(healthProbe(&f) == parent->l && muxclientUnansweredPingMS(ts, state, 105000) == 0 &&
                   ! parent->selection_retired && lineIsAlive(child),
               "waiting for the first probe stalled the parent or blocked new children");
    tunnelHoldPressure(f.next, parent->l, true);
    tunnelPrevDownstreamEst(f.next, parent->l);
    const uint32_t before_ping = f.trace.next_payload;
    healthTime(&f, 109999);
    healthTick(f.mux);
    twfRequire(f.trace.next_payload == before_ping && ! state->awaiting_pong && ! parent->selection_retired,
               "first probe escaped its interval or its unsent deadline retired the parent");
    healthTime(&f, 110000);
    healthTick(f.mux);
    healthTime(&f, 120000);
    healthTick(f.mux);
    twfRequire(f.trace.next_payload == before_ping && ! state->awaiting_pong && ! parent->selection_retired,
               "paused unsent probe was emitted or started a reply deadline");
    tunnelReleaseInput(f.next, parent->l, true);
    tunnelHoldUpstreamInput(f.next, parent->l);
    healthTime(&f, 121000);
    healthTick(f.mux);
    twfRequire(f.trace.next_payload == before_ping && ! state->awaiting_pong &&
                   ! tunnelPayloadPending(parent->l, true) && ! muxOutputCount(&state->output),
               "a held transport queued a probe or started a reply deadline");
    tunnelReleaseUpstreamInput(f.next, parent->l);
    // Let the retry actually expire inside the carrier write. The
    // dispatcher must leave the active callback in control.
    healthTime(&f, 122000);
    f.next->fnPayloadU = healthTickDuringWrite;
    healthSend(&f, child);
    twfRequire(! state->awaiting_pong && state->ping_item && localidletableTestGetDeadline(state->ping_item) == 123000,
               "an expiry during delivery failed to keep exactly one probe retry");
    f.next->fnPayloadU            = twfNextPayload;
    const uint32_t before_handoff = f.trace.next_payload;
    healthTime(&f, 123000);
    healthTick(f.mux);
    twfRequire(f.trace.next_payload == before_handoff + 1 && state->awaiting_pong && state->ping_sent_at_ms == 123000 &&
                   ! parent->selection_retired && lineIsAlive(child),
               "Resume lost the due first probe or started its deadline before handoff");
    fixtureTeardown(&f);
}

static void caseParentHealthClockAndSelection(void)
{
    twfSetCase("selection uses matching Pong and monotonic time, not user traffic or child count");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 2);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 10000;
    healthTime(&f, 0);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    line_t *other = ts->fixed_parent_lines[0] == parent->l ? ts->fixed_parent_lines[1] : ts->fixed_parent_lines[0];
    healthSend(&f, child);
    twfRequire(! parent->parent_state->awaiting_pong, "Data started the probe clock");
    healthStartPing(&f, parent);
    twfRequire(parent->parent_state->ping_sent_at_ms == 0, "monotonic zero is not a valid send time");
    healthTime(&f, 1000);
    healthSend(&f, child);
    sendParentFrame(&f, parent->l, ((muxclient_lstate_t *) lineGetState(child, f.mux))->connection_id, kMuxFlagData, 7);
    sendParentFrame(&f, parent->l, parent->parent_state->ping_token + 1, kMuxFlagPong, 0);
    twfRequire(parent->parent_state->awaiting_pong && parent->parent_state->ping_sent_at_ms == 0,
               "Data or wrong Pong changed the outstanding probe");
    healthTime(&f, 2499);
    bool saw_parent = false, saw_other = false;
    for (unsigned i = 0; i < 16; ++i)
    {
        line_t *chosen = healthProbe(&f);
        saw_parent |= chosen == parent->l;
        saw_other |= chosen == other;
    }
    twfRequire(saw_parent && saw_other, "rendezvous excluded a healthy busier parent");
    healthTime(&f, 2500);
    f.env.loop->cur_time_ms += 3600000;
    for (unsigned i = 0; i < 16; ++i)
        twfRequire(healthProbe(&f) == other, "suspect parent beat a healthy parent");
    twfRequire(! parent->selection_retired, "wall-clock jump caused retirement");
    uint8_t header[kMuxFrameLength];
    writeFrameHeader(header, 0, kMuxFlagPong, parent->parent_state->ping_token);
    for (unsigned part = 0; part < 2; ++part)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
        sbufSetLength(buf, 4);
        sbufWrite(buf, header + 4 * part, 4);
        tunnelPrevDownstreamPayload(f.next, parent->l, buf);
        twfRequire(parent->parent_state->awaiting_pong == (part == 0), "partial Pong acknowledged too early");
    }
    healthTime(&f, 100000);
    for (unsigned i = 0; i < 8; ++i)
        discard healthProbe(&f);
    twfRequire(! parent->selection_retired, "idle parent retired without a missing probe");
    f.trace.len = 0;
    fixtureTeardown(&f);
}

static void caseParentSoftReplacement(bool blocked_output)
{
    twfSetCase("one fixed parent replaces softly, bounds retired ownership, and preserves active children");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 10000;
    healthTime(&f, 1000);
    line_t             *first       = fixtureOpenChild(&f);
    muxclient_lstate_t *first_child = lineGetState(first, f.mux);
    line_t             *old_parent  = first_child->parent->l;
    lineRef(old_parent);
    healthStartPing(&f, first_child->parent);
    healthTime(&f, 11000);
    line_t *second      = fixtureOpenChild(&f);
    line_t *replacement = ((muxclient_lstate_t *) lineGetState(second, f.mux))->parent->l;
    twfRequire(replacement != old_parent && lineIsAlive(first) && first_child->parent->l == old_parent,
               "soft replacement moved or closed the existing child");
    twfRequireEqualU32(ts->worker_states[0].stall_retired_parents, 1, "retired parent was not counted");
    sendParentFrame(&f, old_parent, first_child->connection_id, kMuxFlagData, 7);
    twfRequireEqualU32(f.trace.prev_payload, 1, "retired parent stopped delivering existing traffic");
    healthStartPing(&f, ((muxclient_lstate_t *) lineGetState(second, f.mux))->parent);
    healthTime(&f, 71000);
    line_t *third = fixtureOpenChild(&f);
    twfRequire(((muxclient_lstate_t *) lineGetState(third, f.mux))->parent->l == replacement,
               "retired-parent cap allowed another replacement");
    twfRequireEqualU32(f.trace.next_init, 2, "soft recovery grew the parent pool without a bound");
    twfRequire(f.trace.prev_finish == 0 && lineIsAlive(first), "long one-way traffic was forcibly killed");
    if (blocked_output)
        tunnelHoldPressure(f.next, old_parent, true);
    fixtureFinishChild(&f, first);
    twfRequire(! lineIsAlive(old_parent) && ts->worker_states[0].stall_retired_parents == 0,
               "expired retired parent waited for Resume after its final child left");
    twfRequire(ts->fixed_parent_lines[0] == replacement, "old parent cleanup cleared its replacement's fixed slot");
    lineUnref(old_parent);
    line_t *fourth = fixtureOpenChild(&f);
    twfRequire(((muxclient_lstate_t *) lineGetState(fourth, f.mux))->parent->l != replacement,
               "released retirement capacity was not reusable");
    fixtureTeardown(&f);
}

static line_t *health_other_parent;
static bool    health_request_stop;
static line_t *health_new_child;
static void    healthFinishInEst(tunnel_t *prev, line_t *child)
{
    twfPrevEst(prev, child);
    tunnelCloseFrom(prev, child);
}

static void healthClosingParent(tunnel_t *next, line_t *parent)
{
    twfNextFinish(next, parent);
    if (health_new_child != NULL)
    {
        line_t *child    = health_new_child;
        health_new_child = NULL;
        g_client_fixture->prev->fnPayloadD = closeFromEndpoint;
        sbuf_t *marker                     = bufferpoolGetSmallBuffer(g_client_fixture->env.pool);
        sbufAppendBytesInPlace(marker, "close", 5);
        tunnelDownstreamPayload(g_client_fixture->prev, child, marker);
        twfRequire(lineCanStartWork(child, g_client_fixture->prev), "selection nested a different child");
    }
    if (health_other_parent != NULL)
    {
        line_t *other       = health_other_parent;
        health_other_parent = NULL;
        tunnelCloseFrom(next, other);
    }
    if (health_request_stop)
        twfRequire(wloopRequestQuiesce(g_client_fixture->env.loop), "could not request shutdown during Finish");
}

static void caseIdleStalledParent(unsigned action)
{
    twfSetCase("idle stalled cleanup survives sibling closure and worker quiescence");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 2);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 10000;
    healthTime(&f, 1000);
    line_t *child      = fixtureOpenChild(&f);
    line_t *old_parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent->l;
    lineRef(old_parent);
    healthStartPing(&f, lineGetState(old_parent, f.mux));
    healthTime(&f, 11000);
    tunnelHoldPressure(f.next, old_parent, true);
    fixtureFinishChild(&f, child);
    health_other_parent =
        ts->fixed_parent_lines[0] == old_parent ? ts->fixed_parent_lines[1] : ts->fixed_parent_lines[0];
    health_request_stop = action == 1;
    f.next->fnFinishU = healthClosingParent;
    healthTime(&f, 11000);
    line_t *fresh = lineCreateForTunnel(f.prev, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fresh), IP_PROTO_TCP);
    fixtureTrackChild(&f, fresh);
    health_new_child = action == 2 ? fresh : NULL;
    if (action == 3)
        f.prev->fnEstD = healthFinishInEst;
    const uint32_t before_est    = f.trace.prev_est;
    const uint32_t before_finish = f.trace.prev_finish;
    tunnelNextUpstreamInit(f.prev, fresh);
    twfRequire(! lineIsAlive(old_parent), "idle stalled parent retained blocked output");
    lineUnref(old_parent);
    /* The fresh selection is already admitted before the stale carrier's
     * queued Finish can reach next. Its owner can still close from Est or
     * a queued payload. A stop request leaves this turn admitted. */
    twfRequire(f.trace.prev_est == before_est + 1, "fresh Est was lost or repeated");
    if (action >= 2)
    {
        twfRequire(! lineIsAlive(fresh) && f.trace.prev_finish == before_finish,
                   "source close reflected or revived its child");
        twfRequireLineStateZeroed(fresh, f.mux, "closed child retained mux state");
    }
    if (action == 1)
    {
        twfRequire(wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop),
                   "a stop request closed admission inside Finish");
        twfRequire(lineCanStartWork(fixtureOpenChild(&f), f.mux), "stop request interrupted the admitted turn");
        line_t *late = lineCreateForTunnel(f.prev, 0);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(late), IP_PROTO_TCP);
        fixtureTrackChild(&f, late);
        muxTestQuiesceWorker(f.mux, &f.env.worker);
        tunnelNextUpstreamInit(f.prev, late);
        twfRequire(lineCanStartWork(late, f.prev) && ! lineTunnelIsAttached(late, f.mux),
                   "late Init entered MuxClient after quiescence");
    }
    if (action == 0)
        twfRequire(lineCanStartWork(fixtureOpenChild(&f), f.mux), "sibling close left replacement selection invalid");
    health_request_stop = false;
    fixtureTeardown(&f);
}

static void caseParentHealthDisabled(void)
{
    twfSetCase("disabled keepalive suppresses probes and replacement");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    healthSend(&f, child);
    tunnelPrevDownstreamEst(f.next, parent->l);
    healthTick(f.mux);
    twfRequire(! parent->parent_state->awaiting_pong, "disabled keepalive sent a probe");
    healthTime(&f, UINT64_C(10000000));
    twfRequire(healthProbe(&f) == parent->l && ! parent->selection_retired, "disabled health policy replaced a parent");
    fixtureTeardown(&f);
}

static input_result_t healthImmediateReply(tunnel_t *next, line_t *parent_l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(next, parent_l, buf);
    muxclient_lstate_t *parent = lineGetState(parent_l, g_client_fixture->mux);
    sendParentFrame(g_client_fixture, parent_l, parent->parent_state->ping_token, kMuxFlagPong, 0);
    return kInputReady;
}

static void caseParentHealthReentrantReply(void)
{
    twfSetCase("synchronous reply clears health state published before the send callback");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts     = tunnelGetState(f.mux);
    ts->keepalive              = true;
    ts->ping_interval_ms       = 1000;
    ts->pong_timeout_ms        = 10000;
    healthTime(&f, 0);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    f.next->fnPayloadU         = healthImmediateReply;
    tunnelPrevDownstreamEst(f.next, parent->l);
    healthTime(&f, 1000);
    healthTick(f.mux);
    twfRequire(! parent->parent_state->awaiting_pong && parent->parent_state->peer_keepalive,
               "inline Pong failed to confirm support or clear the probe");
    f.next->fnPayloadU = twfNextPayload;
    fixtureTeardown(&f);
}

static void caseSpliceBatchHealth(void)
{
#if WW_HAVE_SPLICE
    twfSetCase("large splice Data does not start the Ping watchdog");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 10000;
    healthTime(&f, 1234);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    sbuf_t             *buf    = bufferpoolGetSpliceBuffer(f.env.pool);
    twfRequire(buf != NULL, "splice health fixture could not allocate a pipe");
    const int fd = sbufSpliceMetadata(buf).pipefd[1];
    if (fcntl(fd, F_SETPIPE_SZ, kMuxMaxDataFrameLength) < (int) kMuxMaxDataFrameLength)
    {
        lineReuseBuffer(child, buf);
        fixtureTeardown(&f);
        return; // Same host prerequisite as the existing maximum-pipe batch cases.
    }
    uint8_t *bytes = memoryAllocateZero(kMuxMaxDataFrameLength);
    twfRequire(write(fd, bytes, kMuxMaxDataFrameLength) == (ssize_t) kMuxMaxDataFrameLength,
               "could not populate the splice batch");
    memoryFree(bytes);
    buf->capacity = buf->initial_headroom + kMuxMaxDataFrameLength;
    sbufSetLength(buf, kMuxMaxDataFrameLength);
    sbufShiftLeft(buf, 1);
    sbufGetMutablePtr(buf)[0] = 1;
    tunnelNextUpstreamPayload(f.prev, child, buf);
    twfRequire(! parent->parent_state->awaiting_pong, "splice upload incorrectly started the Ping watchdog");
    fixtureTeardown(&f);
#endif
}

static void caseParentProbeDiscoveryAndPause(void)
{
    twfSetCase("probe discovery, one outstanding token, interval, Pause, and late Pong recovery");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 10000;
    healthTime(&f, 0);
    line_t                   *child  = fixtureOpenChild(&f);
    muxclient_lstate_t       *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    muxclient_parent_state_t *state  = parent->parent_state;
    healthTick(f.mux);
    twfRequire(! state->awaiting_pong, "probe sent before transport Est");
    tunnelPrevDownstreamEst(f.next, parent->l);
    healthTime(&f, 1000);
    healthTick(f.mux);
    const uint32_t first = state->ping_token;
    twfRequire(state->awaiting_pong, "first discovery probe missed its interval");
    healthTime(&f, 10999);
    healthTick(f.mux);
    twfRequire(state->ping_token == first, "more than one probe outstanding");
    healthTime(&f, 11000);
    twfRequire(healthProbe(&f) == parent->l, "unsupported peer was replaced");
    healthTick(f.mux);
    twfRequire(state->ping_token != first && ! state->peer_keepalive, "discovery did not retry");
    sendParentFrame(&f, parent->l, first, kMuxFlagPong, 0);
    twfRequire(state->awaiting_pong && ! state->peer_keepalive, "stale discovery Pong accepted");
    sendParentFrame(&f, parent->l, state->ping_token, kMuxFlagPong, 0);
    twfRequire(state->peer_keepalive && ! state->awaiting_pong, "matching Pong failed discovery");
    healthTime(&f, 11999);
    healthTick(f.mux);
    twfRequire(! state->awaiting_pong, "ping interval ignored");
    healthTime(&f, 12000);
    healthTick(f.mux);
    sendParentFrame(&f, parent->l, state->ping_token, kMuxFlagPong, 0);
    healthTime(&f, 13000);
    const uint32_t before_ping = f.trace.next_payload;
    healthTick(f.mux);
    twfRequire(state->awaiting_pong && f.trace.next_payload == before_ping + 1, "due probe was not handed onward");
    tunnelHoldPressure(f.next, parent->l, true);
    healthSend(&f, child);
    const size_t queued = muxOutputCount(&state->output);
    healthTick(f.mux);
    twfRequire(state->awaiting_pong && f.trace.next_payload == before_ping + 1 &&
                   muxOutputCount(&state->output) == queued && queued != 0,
               "paused parent duplicated its outstanding probe or drained application output");
    const uint32_t active_token = state->ping_token;
    healthTime(&f, 22999);
    tunnelHoldPressure(f.next, parent->l, true);
    healthTick(f.mux);
    twfRequire(state->ping_token == active_token && ! parent->selection_retired,
               "paused parent duplicated its probe or retired before the deadline");
    twfRequire(muxclientUnansweredPingMS(ts, state, 22999) == 9999, "Pause froze the reply deadline");
    healthTime(&f, 23000);
    const uint32_t before_init = f.trace.next_init;
    healthTick(f.mux);
    twfRequire(parent->selection_retired && ts->fixed_parent_lines[0] == NULL && lineIsAlive(child) &&
                   f.trace.next_init == before_init && tunnelConsumerPaused(f.mux, parent->l, true),
               "timer did not retire a paused parent without replacing it or killing its child");
    sendParentFrame(&f, parent->l, active_token, kMuxFlagPong, 0);
    twfRequire(parent->selection_retired && ! state->awaiting_pong,
               "late matching Pong restored a retired parent to selection");
    tunnelReleaseInput(f.next, parent->l, true);
    tunnelReleaseInput(f.next, parent->l, true);
    twfRequire(parent->selection_retired, "Resume restored an expired parent to selection");
    fixtureTeardown(&f);
}

static input_result_t healthCloseSnapshot(tunnel_t *next, line_t *parent_l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(next, parent_l, buf);
    muxclient_capacity_fixture_t *f = g_client_fixture;
    if (health_other_parent != NULL)
    {
        line_t *other       = health_other_parent;
        health_other_parent = NULL;
        tunnelCloseFrom(next, other);
    }
    twfRequire(wloopRequestQuiesce(f->env.loop), "probe callback could not request shutdown");
    tunnelCloseFrom(next, parent_l);
    return kInputReady;
}

static void caseParentProbeSnapshotReentrancy(void)
{
    twfSetCase("probe callback may destroy itself and another snapshot parent while requesting shutdown");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 2);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 10000;
    healthTime(&f, 0);
    discard fixtureOpenChild(&f);
    tunnelPrevDownstreamEst(f.next, ts->fixed_parent_lines[0]);
    healthTime(&f, 1);
    tunnelPrevDownstreamEst(f.next, ts->fixed_parent_lines[1]);
    health_other_parent = ts->fixed_parent_lines[1];
    f.next->fnPayloadU  = healthCloseSnapshot;
    healthTime(&f, 1001);
    healthTick(f.mux);
    twfRequire(ts->worker_states[0].owned_parents == NULL, "snapshot retained closed parents");
    twfRequire(wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop),
               "probe callback interrupted the admitted turn");
    muxTestQuiesceWorker(f.mux, &f.env.worker);
    twfRequire(localidletableTestIsQuiesced(ts->worker_states[0].keepalive_table) &&
                   twfComponentTimers(f.env.loop) == 0,
               "quiescence left a keepalive timer after the probe requested shutdown");
    f.next->fnPayloadU = twfNextPayload;
    fixtureTeardown(&f);
}

static void caseParentProbeOtherModes(uint8_t mode)
{
    twfSetCase("timer/counter selection also replaces an unanswered confirmed parent with a one-parent bound");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, mode, 0);
    muxclient_tstate_t *ts   = tunnelGetState(f.mux);
    ts->concurrency_capacity = 100;
    ts->concurrency_duration = UINT32_MAX;
    ts->keepalive            = true;
    ts->ping_interval_ms     = 1000;
    ts->pong_timeout_ms      = 10000;
    healthTime(&f, 0);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    healthStartPing(&f, parent);
    tunnelHoldPressure(f.next, parent->l, true);
    healthTime(&f, 10000);
    const uint32_t before_init = f.trace.next_init;
    healthTick(f.mux);
    twfRequire(parent->selection_retired && ts->worker_states[0].selectable_parent == NULL && lineIsAlive(child) &&
                   f.trace.next_init == before_init,
               "paused non-fixed parent did not retire on the worker timer");
    line_t             *second      = fixtureOpenChild(&f);
    muxclient_lstate_t *replacement = ((muxclient_lstate_t *) lineGetState(second, f.mux))->parent;
    twfRequire(replacement != parent && parent->selection_retired && lineIsAlive(child),
               "missing Pong did not retire softly");
    healthStartPing(&f, replacement);
    healthTime(&f, 20000);
    twfRequire(healthProbe(&f) == replacement->l && ts->worker_states[0].stall_retired_parents == 1,
               "non-fixed recovery exceeded its bound");
    fixtureTeardown(&f);
}

static void checkIdleParentTimeout(bool at_transport)
{
    twfSetCase(at_transport ? "idle timeout aborts a handoff already parked at the transport"
                            : "worker timer closes an idle expired parent and blocked final output without Resume");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts     = tunnelGetState(f.mux);
    ts->keepalive              = true;
    ts->ping_interval_ms       = 1000;
    ts->pong_timeout_ms        = 10000;
    const uint64_t reservation = (uint64_t) ts->limits.parent_buffer_limit + ts->limits.parent_write_limit;
    muxMemoryBudgetInit(&ts->memory_budget, reservation, ts->limits.parent_buffer_limit, ts->limits.parent_write_limit);
    healthTime(&f, 1000);
    line_t             *child    = fixtureOpenChild(&f);
    muxclient_lstate_t *parent   = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    line_t             *parent_l = parent->l;
    lineRef(parent_l);
    healthStartPing(&f, parent);
    const uint32_t     sent = f.trace.next_payload;
    twf_payload_gate_t gate = {0};
    if (at_transport)
    {
        // Let Data leave Mux, then park it at the next hop. The final
        // Close remains queued at Mux behind that accepted handoff.
        wloopEnterOperation();
        healthSend(&f, child);
        twfParkPayload(&gate, f.next, parent_l, true);
        wloopLeaveOperation(f.env.loop);
    }
    else
        tunnelHoldPressure(f.next, parent_l, true);
    fixtureFinishChild(&f, child);
    twfRequire(lineIsAlive(parent_l) && ! parent->children_count && linePayloadParked(parent_l, true) &&
                   tunnelReceiverPayloadPending(f.mux, parent_l, true) &&
                   tunnelReceiverPayloadPending(f.next, parent_l, true) == at_transport &&
                   atomicLoadU64Relaxed(&ts->memory_budget.used) == reservation,
               "idle timeout fixture lost its blocked output or parent reservation");
    healthTime(&f, 10999);
    healthTick(f.mux);
    twfRequire(lineIsAlive(parent_l), "idle parent closed before its reply deadline");
    healthTime(&f, 11000);
    healthTick(f.mux);
    twfRequire(! lineIsAlive(parent_l) && parent_l->aborting == at_transport && ! ts->fixed_parent_lines[0] &&
                   f.trace.next_init == 1 && f.trace.next_payload == sent && ! lineQueuedPayloadCount(parent_l, true) &&
                   ! localidletableGetItemCount(ts->worker_states[0].keepalive_table) &&
                   ! atomicLoadU64Relaxed(&ts->memory_budget.used),
               "idle timeout used the wrong close, sent blocked output or retained carrier resources");
    lineUnref(parent_l);
    fixtureTeardown(&f);
}

static void caseIdleParentTimeoutWhilePaused(void)
{
    checkIdleParentTimeout(false);
    checkIdleParentTimeout(true);
}

static void caseSeparatePingAndReplyItems(void)
{
    twfSetCase("Pong cancels only its reply item and preserves the next ping schedule");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 90000;
    healthTime(&f, 1000);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    tunnelPrevDownstreamEst(f.next, parent->l);
    muxclient_parent_state_t *state = parent->parent_state;
    local_idle_item_t        *ping  = state->ping_item;
    twfRequire(ping != NULL && state->pong_deadline_item == NULL, "Est did not arm exactly one ping obligation");
    healthTime(&f, 2000);
    healthTick(f.mux);
    twfRequire(state->ping_item == ping && state->pong_deadline_item != NULL &&
                   localidletableTestGetDeadline(ping) == 3000 &&
                   localidletableTestGetDeadline(state->pong_deadline_item) == 92000,
               "ping and reply obligations did not get separate deadlines");
    healthTime(&f, 2500);
    sendParentFrame(&f, parent->l, state->ping_token, kMuxFlagPong, 0);
    twfRequire(state->ping_item == ping && state->pong_deadline_item == NULL &&
                   localidletableTestGetDeadline(ping) == 3000 &&
                   localidletableGetItemCount(ts->worker_states[0].keepalive_table) == 1,
               "matching Pong moved the ping deadline or retained its reply item");
    healthTime(&f, 3000);
    healthTick(f.mux);
    twfRequire(state->awaiting_pong && state->ping_sent_at_ms == 3000 &&
                   localidletableTestGetDeadline(state->pong_deadline_item) == 93000,
               "acknowledging a long watchdog postponed the next ping");
    healthTime(&f, 4000);
    healthTick(f.mux);
    twfRequire(state->ping_token == 2 && localidletableTestGetDeadline(state->pong_deadline_item) == 93000,
               "waiting ping extended the independent reply deadline");
    fixtureTeardown(&f);
}

static void expireDuringClose(tunnel_t *t, line_t *child)
{
    t->onProtocolProgress = muxProtocolProgress;
    twfRequire(tunnelNotified(t, child, true, kNotifyTurn), "missing fixture turn");
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, t))->parent;
    line_t             *line   = parent->l;
    // Close admission from the child. The pending cleanup still owns
    // both timer items when the expiry sweep starts.
    tunnelCloseFrom(t, line);
    twfRequire(lineIsAlive(line) && ! lineCanStartWork(line, t), "parent cleanup did not wait for child dispatch");
    healthTick(t);
    twfRequire(parent->parent_state->pong_deadline_item == NULL,
               "ineligible parent retained its expired Pong deadline");
}

static void caseCappedTimeoutRetriesWithoutSelection(bool retiring)
{
    twfSetCase("a capped timeout retries after retirement capacity is released without new child selection");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 1000;
    ts->pong_timeout_ms    = 1000;
    healthTime(&f, 1000);
    line_t             *first = fixtureOpenChild(&f);
    muxclient_lstate_t *old   = ((muxclient_lstate_t *) lineGetState(first, f.mux))->parent;
    healthStartPing(&f, old);
    healthTime(&f, 2000);
    healthTick(f.mux);
    twfRequire(old->selection_retired, "initial timeout did not occupy retirement capacity");
    line_t             *second      = fixtureOpenChild(&f);
    muxclient_lstate_t *replacement = ((muxclient_lstate_t *) lineGetState(second, f.mux))->parent;
    healthStartPing(&f, replacement);
    healthTime(&f, 3000);
    if (retiring)
    {
        twfSetCase("Pong deadline expires with no retirement capacity while parent cleanup is pending");
        line_t *carrier = replacement->l;
        lineRef(carrier);
        f.mux->onProtocolProgress = expireDuringClose;
        twfRequire(tunnelRequestTurn(f.mux, second, true, false),
                   "could not schedule the expiry during child dispatch");
        twfRequire(! lineIsAlive(carrier) && ! lineIsAlive(second) && lineIsAlive(first) &&
                       localidletableGetItemCount(ts->worker_states[0].keepalive_table) == 0,
                   "expired parent or borrowed timer survived parent cleanup");
        twfReleaseObservedLine(carrier);
        fixtureTeardown(&f);
        return;
    }
    healthTick(f.mux);
    twfRequire(! replacement->selection_retired && replacement->parent_state->pong_deadline_item != NULL &&
                   replacement->parent_state->ping_sent_at_ms == 2000 &&
                   localidletableTestGetDeadline(replacement->parent_state->pong_deadline_item) == 4000,
               "capped timeout retired another parent or forgot its pending expiry");
    const uint32_t initialized = f.trace.next_init;
    fixtureFinishChild(&f, first);
    twfRequire(ts->worker_states[0].stall_retired_parents == 0, "old parent did not release retirement capacity");
    healthTime(&f, 4000);
    healthTick(f.mux);
    twfRequire(replacement->selection_retired && lineIsAlive(second) && f.trace.next_init == initialized &&
                   replacement->parent_state->ping_item == NULL &&
                   replacement->parent_state->pong_deadline_item == NULL,
               "deferred timeout needed selection, created a replacement, or retained retired health items");
    fixtureTeardown(&f);
}

static void caseReplyDeadlinePrecedesNextPing(void)
{
    twfSetCase("subsecond reply expiry retires a paused parent before its longer ping interval");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(f.mux);
    ts->keepalive          = true;
    ts->ping_interval_ms   = 10000;
    ts->pong_timeout_ms    = 100;
    healthTime(&f, 1000);
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    healthStartPing(&f, parent);
    twfRequire(localidletableTestGetDeadline(parent->parent_state->pong_deadline_item) == 1100 &&
                   localidletableTestGetDeadline(parent->parent_state->ping_item) == 11000,
               "short reply timeout was tied to the next ping");
    tunnelHoldPressure(f.next, parent->l, true);
    healthTime(&f, 1099);
    healthTick(f.mux);
    twfRequire(! parent->selection_retired, "parent retired before its elapsed reply timeout");
    healthTime(&f, 1100);
    healthTick(f.mux);
    twfRequire(parent->selection_retired && lineIsAlive(child),
               "separate short reply obligation waited for a ping or terminated the child");
    fixtureTeardown(&f);
}

static void caseKeepaliveTableAdmission(bool quiesce_before_est)
{
    twfSetCase("keepalive table starts lazily at Est and quiescence prevents late admission");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts     = tunnelGetState(f.mux);
    ts->keepalive              = true;
    ts->ping_interval_ms       = 1000;
    ts->pong_timeout_ms        = 10000;
    line_t             *child  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    twfRequire(ts->worker_states[0].keepalive_table == NULL, "Init eagerly created a keepalive table");
    if (quiesce_before_est)
        muxTestQuiesceWorker(f.mux, &f.env.worker);
    tunnelPrevDownstreamEst(f.next, parent->l);
    if (quiesce_before_est)
    {
        twfRequire(ts->worker_states[0].keepalive_table == NULL && parent->parent_state->ping_item == NULL,
                   "late Est admitted a table or ping after quiescence");
    }
    else
    {
        local_idle_table_t *table = ts->worker_states[0].keepalive_table;
        twfRequire(table != NULL && parent->parent_state->ping_item != NULL && f.trace.next_payload == 0,
                   "Est failed lazy scheduling or sent an immediate probe");
        uint64_t deadline = localidletableTestGetDeadline(parent->parent_state->ping_item);
        twfRequire(deadline == wloopNowMonotonicMS(f.env.loop) + 1000,
                   "cold timer clock refresh shortened the first ping interval");
        tunnelPrevDownstreamEst(f.next, parent->l);
        twfRequire(ts->worker_states[0].keepalive_table == table &&
                       localidletableTestGetDeadline(parent->parent_state->ping_item) == deadline,
                   "repeated Est reset the lazy schedule");
    }
    fixtureTeardown(&f);
}

static void caseKeepaliveLoopAdmission(mux_idle_timer_stop_t stop)
{
    twfSetCase("MuxClient final Est publishes keepalive before owner quiescence");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts           = tunnelGetState(f.mux);
    ts->keepalive                    = true;
    ts->ping_interval_ms             = 1000;
    ts->pong_timeout_ms              = 10000;
    line_t                   *child  = fixtureOpenChild(&f);
    muxclient_lstate_t       *parent = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    muxclient_worker_state_t *worker = &ts->worker_states[0];
    if (stop == kMuxIdleTimerNoStop)
    {
        worker->keepalive_table = localIdleTableCreate(f.env.loop);
        twfRequire(wloopRequestQuiesce(f.env.loop), "failed to request stop with an existing table");
    }
    stop_during_idle_timer_add = stop;
    tunnelPrevDownstreamEst(f.next, parent->l);
    twfRequire(stop_during_idle_timer_add == kMuxIdleTimerNoStop && ! wloopIsQuiescing(f.env.loop),
               "stop request revoked the final Est operation");
    muxclient_parent_state_t *state = parent->parent_state;
    local_idle_table_t *table = worker->keepalive_table;
    twfRequire(state->transport_established && ! state->awaiting_pong && state->pong_deadline_item == NULL &&
                   table != NULL && state->ping_item != NULL && localidletableGetItemCount(table) == 1,
               "final Est did not retain its keepalive inventory for owner cleanup");
    healthSend(&f, child);
    twfRequireEqualU32(f.trace.next_payload, 1, "final Est dropped the initialized child's synchronous Payload");
    line_t *parent_l = parent->l;
    lineRef(parent_l);
    muxTestStopWorker(f.mux, &f.env.worker);
    twfRequire(worker->keepalive_table == NULL && worker->owned_parents == NULL && ! lineIsAlive(parent_l) &&
                   twfComponentTimers(f.env.loop) == 0,
               "worker Stop left an owned parent or keepalive timer");
    lineUnref(parent_l);
    fixtureTeardown(&f);
}
