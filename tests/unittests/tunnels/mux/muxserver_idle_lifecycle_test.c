/*
 * Covers: muxserver idle lifecycle; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseNaturalExpiryDetachesBeforeAddressReuse, caseDrainCallbackSkipsSecondRemoval,
 * caseIdleActivityAndSiblingIsolation, caseOutgoingDataIndependentlyPromotes,
 * caseDetachedActualIdleExpirySendsNoParentClose, casePayloadAfterWorkerStopCannotReopenInventory,
 * caseQuiescenceRefusesPayload, caseShutdownFullInventory; the driver lists the remaining cases
 * CTest: waterwall.muxserver_idle_lifecycle_unit
 */
#include "MuxServer/structure.h"
#include "net/tunnel_flow_advanced.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/payload_gate.h"
#include "fixtures/worker_shutdown.h"
#include "mux_idle_timer_admission_fixture.h"
#include "muxserver_fixture.h"

enum
{
    kIdleBufferSize = 64 * 1024,
    kInitialTimeout = 10,
    kActiveTimeout  = 100,
};

typedef struct muxserver_idle_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_chain_t  *chain;
    tunnel_t        *prev;
    tunnel_t        *mux;
    tunnel_t        *next;
    line_t          *parent_l;
    uint8_t          capture[8U * kMuxFrameLength];
    mux_cid_t        reentrant_cid;
    uintptr_t        expired_address;
    unsigned         aborts;
    bool             reenter_on_close;
} muxserver_idle_fixture_t;

static muxserver_idle_fixture_t *g_idle_fixture;

static void writeFrameHeader(uint8_t *out, uint32_t length, uint8_t flags, mux_cid_t cid)
{
    out[0] = (uint8_t) (length >> 16U);
    out[1] = (uint8_t) (length >> 8U);
    out[2] = (uint8_t) length;
    out[3] = flags;
    out[4] = (uint8_t) ((cid >> 24U) & 0xFFU);
    out[5] = (uint8_t) ((cid >> 16U) & 0xFFU);
    out[6] = (uint8_t) ((cid >> 8U) & 0xFFU);
    out[7] = (uint8_t) (cid & 0xFFU);
}

static mux_cid_t readFrameCid(const uint8_t *bytes)
{
    return ((mux_cid_t) bytes[4] << 24U) | ((mux_cid_t) bytes[5] << 16U) | ((mux_cid_t) bytes[6] << 8U) |
           (mux_cid_t) bytes[7];
}

static tunnel_payload_result_t submitFrame(muxserver_idle_fixture_t *fixture, mux_cid_t cid, uint8_t flags,
                                           uint32_t length, uint8_t body)
{
    sbuf_t *frame = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(frame, kMuxFrameLength + length);
    writeFrameHeader(sbufGetMutablePtr(frame), length, flags, cid);
    if (length != 0)
    {
        memorySet(sbufGetMutablePtr(frame) + kMuxFrameLength, body, length);
    }
    return tunnelSubmitPayload(fixture->prev, fixture->parent_l, true, frame, NULL, NULL);
}

static void sendFrame(muxserver_idle_fixture_t *fixture, mux_cid_t cid, uint8_t flags, uint32_t length, uint8_t body)
{
    submitFrame(fixture, cid, flags, length, body);
    if (! wloopQuiesceRequested(fixture->env.loop) && ! wloopIsQuiescing(fixture->env.loop))
        muxTestSettle();
}

static void startIdleParent(muxserver_idle_fixture_t *fixture)
{
    fixture->parent_l = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->parent_l), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, fixture->parent_l);
}

static void closeIdleParent(muxserver_idle_fixture_t *fixture)
{
    if (fixture->parent_l == NULL)
        return;
    if (lineCanStartWork(fixture->parent_l, fixture->prev))
        tunnelCloseFrom(fixture->prev, fixture->parent_l);
    twfReleaseObservedLine(fixture->parent_l);
    fixture->parent_l = NULL;
}

static void serviceCleanup(tunnel_t *next, line_t *line, line_cleanup_reason_t reason)
{
    discard line;
    twfRequire(g_idle_fixture->next == next, "cleanup ran on the wrong service");
    if (reason == kLineCleanupAbort)
        ++g_idle_fixture->aborts;
}

static void idleFixtureSetup(muxserver_idle_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kIdleBufferSize, kMuxFrameLength * 2U);
    fixture->trace.capture          = fixture->capture;
    fixture->trace.capture_capacity = sizeof(fixture->capture);
    fixture->prev                   = twfCreatePrevTunnel(&fixture->trace);
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->mux != NULL, "failed to create MuxServer idle fixture");
    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->next);

    muxserver_tstate_t *ts                = tunnelGetState(fixture->mux);
    ts->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->limits.max_children                  = 16;
    ts->max_live_children                 = 16;
    ts->memory_fallback_max_live_children = 16;
    ts->initial_child_idle_timeout_ms     = kInitialTimeout;
    ts->active_child_idle_timeout_ms      = kActiveTimeout;
    ts->memory_high_watermark_percent     = 85;
    ts->memory_low_watermark_percent      = 75;
    ts->workers_count                     = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});

    fixture->next->onLineCleanup = serviceCleanup;
    muxserverTestBind(fixture->mux);
    fixture->chain = twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->mux, fixture->next}, 3, false);
    startIdleParent(fixture);
    g_idle_fixture = fixture;
}

static void idleFixtureTeardown(muxserver_idle_fixture_t *fixture)
{
    muxTestDrainWorker(fixture->mux, &fixture->env.worker);
    closeIdleParent(fixture);
    muxserverTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 0, "idle fixture retained a live-child reservation");
    twfRequireEqualU32(ts->worker_states[0].detached_registry.count, 0, "idle fixture retained a detached child");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->mux);
    tunnelDestroy(fixture->next);
    g_idle_fixture = NULL;
    twfWorkerEnvTeardown(&fixture->env);
}

static muxserver_lstate_t *findChild(muxserver_idle_fixture_t *fixture, mux_cid_t cid)
{
    muxserver_lstate_t *parent_ls = lineGetState(fixture->parent_l, fixture->mux);
    return muxFindChildByConnectionId(parent_ls, cid);
}

static void requireOpenInventory(muxserver_idle_fixture_t *fixture, uint32_t expected)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32(atomicLoadRelaxed(&ts->live_children_count), expected, "wrong aggregate live-child count");
    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    twfRequire((table == NULL ? 0 : localidletableGetItemCount(table)) == expected, "wrong idle inventory count");
    twfRequire(masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == expected + (fixture->parent_l != NULL),
               "wrong child pool checkout");
    if (fixture->parent_l != NULL)
    {
        muxserver_lstate_t *parent = lineGetState(fixture->parent_l, fixture->mux);
        twfRequireEqualU32(parent->children_count, expected, "wrong parent child count");
    }
}

static void checkTimerAdmissionReservation(void)
{
    muxserver_idle_fixture_t *fixture = g_idle_fixture;
    muxserver_tstate_t       *ts      = tunnelGetState(fixture->mux);
    muxserver_lstate_t       *parent  = lineGetState(fixture->parent_l, fixture->mux);
    twfRequire(atomicLoadRelaxed(&ts->live_children_count) == 1 && parent->children_count == 0 &&
                   masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == 1,
               "idle table admission did not own exactly one unpublished child reservation");
}

static void caseOpenLoopAdmission(mux_idle_timer_stop_t stop, bool two_opens)
{
    twfSetCase("MuxServer finishes admitted Open frames after a stop request");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    muxserver_tstate_t *ts     = tunnelGetState(fixture.mux);
    line_t             *parent = fixture.parent_l;
    lineRef(parent);
    unsigned live_children = 0;
    if (stop == kMuxIdleTimerNoStop)
    {
        sendFrame(&fixture, 121, kMuxFlagOpen, 0, 0);
        ++live_children;
        twfRequire(wloopRequestQuiesce(fixture.env.loop), "failed to request stop with one live child");
    }
    stop_during_idle_timer_add  = stop;
    check_before_idle_timer_add = checkTimerAdmissionReservation;
    if (two_opens)
    {
        sbuf_t *frames = bufferpoolGetLargeBuffer(fixture.env.pool);
        sbufSetLength(frames, 2 * kMuxFrameLength);
        writeFrameHeader(sbufGetMutablePtr(frames), 0, kMuxFlagOpen, 122);
        writeFrameHeader(sbufGetMutablePtr(frames) + kMuxFrameLength, 0, kMuxFlagOpen, 123);
        tunnelNextUpstreamPayload(fixture.prev, parent, frames);
        live_children += 2;
    }
    else
    {
        sendFrame(&fixture, 122, kMuxFlagOpen, 0, 0);
        ++live_children;
    }
    check_before_idle_timer_add = NULL;
    twfRequire(stop_during_idle_timer_add == kMuxIdleTimerNoStop && ! wloopIsQuiescing(fixture.env.loop),
               "stop request revoked the admitted Open batch");
    requireOpenInventory(&fixture, live_children);
    twfRequireEqualU32(fixture.trace.next_init, live_children, "Open batch did not finish initializing its children");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "Open batch prematurely finished a child");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "Open batch reflected a carrier Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "stop request rejected an admitted Open");
    twfRequire(lineIsAlive(parent), "stop request changed the parent lifetime");
    muxTestStopWorker(fixture.mux, &fixture.env.worker);
    requireOpenInventory(&fixture, 0);
    twfRequire(ts->worker_states[0].child_idle_table == NULL && twfComponentTimers(fixture.env.loop) == 0,
               "owner Stop left an armed child table after closure");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "owner Stop reported successful child Finish");
    twfRequireEqualU32(fixture.aborts, live_children, "owner Stop lost or duplicated child Abort");
    lineUnref(parent);
    idleFixtureTeardown(&fixture);
}

static input_result_t reenterOpenOnClose(tunnel_t *prev, line_t *parent_l, input_t *input)
{
    sbuf_t                   *buf     = inputTake(input);
    muxserver_idle_fixture_t *fixture = g_idle_fixture;
    twfRequire(fixture != NULL && fixture->prev == prev && fixture->parent_l == parent_l,
               "idle Close re-entry reached the wrong parent");
    twfRequireEqualU32(sbufGetLength(buf), kMuxFrameLength, "idle expiry emitted a non-control frame");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    twfRequire(bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == kMuxFlagClose,
               "idle expiry emitted malformed Close bytes");
    twfRequire(readFrameCid(bytes) != fixture->reentrant_cid, "idle expiry closed the replacement CID");
    fixture->trace.prev_payload++;
    twfCapture(&fixture->trace, buf);
    lineReuseBuffer(parent_l, buf);

    twfRequire(fixture->reenter_on_close, "unexpected idle Close callback re-entry");
    fixture->reenter_on_close = false;
    submitFrame(fixture, fixture->reentrant_cid, kMuxFlagOpen, 0, 0);
    twfRequire(findChild(fixture, fixture->reentrant_cid) == NULL, "replacement Open nested across a direction change");
    return kInputReady;
}

static void caseNaturalExpiryDetachesBeforeAddressReuse(void)
{
    twfSetCase("MuxServer natural expiry detaches its pointer key before re-entrant pooled address reuse");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 101, kMuxFlagOpen, 0, 0);
    muxserver_lstate_t *child_ls = findChild(&fixture, 101);
    twfRequire(child_ls != NULL, "production Open did not create child A");
    fixture.expired_address      = (uintptr_t) child_ls->l;
    muxserver_tstate_t *ts       = tunnelGetState(fixture.mux);
    local_idle_table_t *table    = ts->worker_states[0].child_idle_table;
    const uint64_t      deadline = localidletableTestGetDeadline(child_ls->child_idle_item);

    fixture.reentrant_cid    = 202;
    fixture.reenter_on_close = true;
    fixture.prev->fnPayloadD = reenterOpenOnClose;
    localidletableTestSetNowMS(table, deadline);
    localidletableTestRunExpiry(table);

    muxTestSettle();
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    muxserver_lstate_t *new_ls    = findChild(&fixture, 202);
    twfRequire(new_ls != NULL && ! fixture.reenter_on_close, "re-entrant child B was not published in the CID index");
    twfRequire((uintptr_t) new_ls->l == fixture.expired_address,
               "fixture did not deterministically exercise immediate line-address reuse");
    twfRequire(findChild(&fixture, 101) == NULL, "expired child A remained in the CID map");
    twfRequireEqualU32(parent_ls->children_count, 1, "natural expiry did not leave exactly child B attached");
    twfRequireEqualU32((uint32_t) mux_child_map_t_size(&parent_ls->parent_state->child_map),
                       1,
                       "natural expiry left stale CID index state");
    twfRequireEqualU32(
        (uint32_t) localidletableGetItemCount(table), 1, "natural expiry did not leave exactly B's idle item");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       1,
                       "natural expiry did not release A and reserve B exactly once");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "natural expiry did not finish only child A toward next");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "natural expiry emitted more than one Close(A)");
    twfRequire(lineIsAlive(fixture.parent_l), "natural child expiry destroyed the parent");
    idleFixtureTeardown(&fixture);
}

static void caseDrainCallbackSkipsSecondRemoval(void)
{
    twfSetCase("MuxServer idle drain callback accepts an item already detached from both indexes");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 303, kMuxFlagOpen, 0, 0);
    muxserver_tstate_t *ts    = tunnelGetState(fixture.mux);
    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    muxTestDrainWorker(fixture.mux, &fixture.env.worker);
    localidletableDrainItems(table);
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "idle drain manufactured a Close frame");
    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    twfRequireEqualU32(parent_ls->children_count, 0, "idle drain retained its child");
    twfRequireEqualU32((uint32_t) localidletableGetItemCount(table), 0, "idle drain retained its item");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 0, "idle drain retained its reservation");
    idleFixtureTeardown(&fixture);
}

static void casePartialBodyIdle(bool streaming, bool expire)
{
    twfSetCase("revisiting a partial service body cannot count the same bytes as fresh activity");
    muxserver_idle_fixture_t f;
    idleFixtureSetup(&f);
    sendFrame(&f, 501, kMuxFlagOpen, 0, 0);
    muxserver_lstate_t *child = findChild(&f, 501);
    local_idle_table_t *table = child->child_idle_item->table;
    if (streaming)
    {
        sendFrame(&f, 501, kMuxFlagData, 1, 'a');
        tunnelHoldUpstreamInput(f.next, child->l);
    }
    sbuf_t *prefix = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(prefix, kMuxFrameLength + 1);
    writeFrameHeader(sbufGetMutablePtr(prefix), 2, kMuxFlagData, 501);
    sbufGetMutablePtr(prefix)[kMuxFrameLength] = 'x';
    tunnelNextUpstreamPayload(f.prev, f.parent_l, prefix);
    muxTestSettle();
    const uint64_t deadline = localidletableTestGetDeadline(child->child_idle_item);
    twfRequire(child->child_has_payload_activity && f.trace.next_payload == (unsigned) streaming,
               "a retained service prefix needs an active timer and cannot be delivered yet");
    localidletableTestSetNowMS(table, deadline - 1U);
    if (! streaming)
        tunnelHoldUpstreamInput(f.next, child->l);
    muxTestSettle();
    tunnelReleaseUpstreamInput(f.next, child->l);
    muxTestSettle();
    twfRequire(localidletableTestGetDeadline(child->child_idle_item) == deadline &&
                   f.trace.next_payload == (streaming ? 2U : 0U),
               "a gate change refreshed idle, withheld a ready prefix or split a first frame");
    if (expire)
    {
        line_t *service = child->l;
        lineRef(service);
        twfRequireEqualU32(f.trace.prev_payload, 2, "input hold did not send FlowPause and FlowResume");
        const size_t before = f.trace.capture_len;
        localidletableTestSetNowMS(table, deadline);
        localidletableTestRunExpiry(table);
        muxTestSettle();
        twfRequire(! lineIsAlive(service) && service->aborting && ! f.trace.next_finish && f.trace.prev_payload == 3 &&
                       f.trace.capture_len == before + kMuxFrameLength && f.capture[before + 3] == kMuxFlagClose &&
                       readFrameCid(f.capture + before) == 501 && findChild(&f, 501) == NULL &&
                       lineCanStartWork(f.parent_l, f.mux),
                   "idle expiry during Data reported a successful ending or lost the carrier");
        twfReleaseObservedLine(service);
    }
    sbuf_t *tail = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(tail, 1);
    sbufWriteUI8(tail, 'y');
    tunnelNextUpstreamPayload(f.prev, f.parent_l, tail);
    muxTestSettle();
    if (expire)
    {
        sendFrame(&f, 502, kMuxFlagOpen, 0, 0);
        sendFrame(&f, 502, kMuxFlagData, 1, 'z');
        twfRequire(findChild(&f, 502) != NULL && f.trace.next_payload == (streaming ? 3U : 1U) &&
                       f.trace.next_payload_bytes == (streaming ? 3U : 1U),
                   "the parser replayed the expired suffix or lost the next child's frame");
    }
    else
        twfRequire(localidletableTestGetDeadline(child->child_idle_item) > deadline &&
                       f.trace.next_payload == (streaming ? 3U : 1U) && f.trace.next_payload_bytes == 2U + streaming,
                   "an actual suffix failed to refresh idle or deliver the complete frame");
    idleFixtureTeardown(&f);
}

static void caseIdleActivityAndSiblingIsolation(void)
{
    twfSetCase("MuxServer idle phases refresh only on nonempty Data and preserve siblings");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 401, kMuxFlagOpen, 0, 0);
    sendFrame(&fixture, 402, kMuxFlagOpen, 0, 0);
    muxserver_lstate_t *child_ls   = findChild(&fixture, 401);
    muxserver_lstate_t *sibling_ls = findChild(&fixture, 402);
    twfRequire(child_ls != NULL && sibling_ls != NULL, "idle activity fixture did not admit both children");
    muxserver_tstate_t *ts               = tunnelGetState(fixture.mux);
    local_idle_table_t *table            = ts->worker_states[0].child_idle_table;
    const uint64_t      initial_deadline = localidletableTestGetDeadline(child_ls->child_idle_item);
    localidletableTestSetNowMS(table, initial_deadline - 1U);
    localidletableKeepIdleItemForAtleast(table, sibling_ls->child_idle_item, 1000U);

    tunnelPrevDownstreamEst(fixture.next, child_ls->l);
    sendFrame(&fixture, 401, kMuxFlagFlowPause, 0, 0);
    sendFrame(&fixture, 401, kMuxFlagFlowResume, 0, 0);
    sendFrame(&fixture, 401, kMuxFlagData, 0, 0);
    sbuf_t *empty = bufferpoolGetLargeBuffer(fixture.env.pool);
    tunnelPrevDownstreamPayload(fixture.next, child_ls->l, empty);
    twfRequire(! child_ls->child_has_payload_activity &&
                   localidletableTestGetDeadline(child_ls->child_idle_item) == initial_deadline,
               "Init/Est/flow control or zero-length Data promoted the idle phase");

    sendFrame(&fixture, 401, kMuxFlagData, 1, 0x41);
    twfRequire(child_ls->child_has_payload_activity, "nonempty incoming Data did not promote active idle");
    const uint64_t first_active_deadline = localidletableTestGetDeadline(child_ls->child_idle_item);
    twfRequire(first_active_deadline > initial_deadline, "incoming Data did not extend the idle deadline");

    localidletableTestSetNowMS(table, first_active_deadline - 1U);
    sbuf_t *outgoing = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(outgoing, 1);
    sbufGetMutablePtr(outgoing)[0] = 0x42;
    tunnelPrevDownstreamPayload(fixture.next, child_ls->l, outgoing);
    const uint64_t refreshed_deadline = localidletableTestGetDeadline(child_ls->child_idle_item);
    twfRequire(refreshed_deadline > first_active_deadline, "repeated nonempty activity did not extend the deadline");

    localidletableTestSetNowMS(table, first_active_deadline);
    localidletableTestRunExpiry(table);
    twfRequire(findChild(&fixture, 401) == child_ls, "expiry at an old deadline removed a refreshed child");

    const uint32_t finishes_before = fixture.trace.next_finish;
    localidletableTestSetNowMS(table, refreshed_deadline);
    localidletableTestRunExpiry(table);
    twfRequire(findChild(&fixture, 401) == NULL, "expiry at the refreshed deadline retained the idle child");
    twfRequire(findChild(&fixture, 402) == sibling_ls && lineIsAlive(fixture.parent_l),
               "one child expiry destroyed its parent or sibling");
    twfRequireEqualU32(
        fixture.trace.next_finish, finishes_before + 1U, "one child expiry invoked Finish in an extra direction");
    const uint32_t sibling_payloads = fixture.trace.next_payload;
    sendFrame(&fixture, 402, kMuxFlagData, 1, 0x55);
    twfRequireEqualU32(
        fixture.trace.next_payload, sibling_payloads + 1U, "surviving sibling stopped dispatching production Data");
    idleFixtureTeardown(&fixture);
}

static void caseOutgoingDataIndependentlyPromotes(void)
{
    twfSetCase("MuxServer first nonempty outgoing Data independently promotes active idle");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 501, kMuxFlagOpen, 0, 0);
    muxserver_lstate_t *child_ls         = findChild(&fixture, 501);
    const uint64_t      initial_deadline = localidletableTestGetDeadline(child_ls->child_idle_item);
    muxserver_tstate_t *ts               = tunnelGetState(fixture.mux);
    local_idle_table_t *table            = ts->worker_states[0].child_idle_table;
    localidletableTestSetNowMS(table, initial_deadline - 1U);
    sbuf_t *payload = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0x71;
    tunnelPrevDownstreamPayload(fixture.next, child_ls->l, payload);
    twfRequire(child_ls->child_has_payload_activity &&
                   localidletableTestGetDeadline(child_ls->child_idle_item) > initial_deadline,
               "first nonempty outgoing Data did not promote active idle");
    idleFixtureTeardown(&fixture);
}

static void caseDetachedActualIdleExpirySendsNoParentClose(void)
{
    twfSetCase("MuxServer detached actual idle expiry releases its slot without a parent Close");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 601, kMuxFlagOpen, 0, 0);
    muxserver_lstate_t *child_ls = findChild(&fixture, 601);
    line_t             *service  = child_ls->l;
    lineRef(service);
    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, fixture.next, service, true);
    sendFrame(&fixture, 601, kMuxFlagData, 1, 0x61);
    muxserver_tstate_t *ts       = tunnelGetState(fixture.mux);
    local_idle_table_t *table    = ts->worker_states[0].child_idle_table;
    const uint64_t      deadline = localidletableTestGetDeadline(child_ls->child_idle_item);

    closeIdleParent(&fixture);
    twfRequireEqualU32(
        ts->worker_states[0].reactive.blocked_count, 1, "parent loss did not retain the live detached child");
    const uint32_t parent_payloads = fixture.trace.prev_payload;

    localidletableTestSetNowMS(table, deadline);
    localidletableTestRunExpiry(table);
    twfRequireEqualU32(
        ts->worker_states[0].reactive.detached_count, 0, "detached idle expiry retained the child inventory");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "detached idle expiry retained the aggregate reservation");
    twfRequireEqualU32(
        fixture.trace.prev_payload, parent_payloads, "detached idle expiry emitted Close toward a missing parent");
    twfRequire(! fixture.trace.next_finish && fixture.aborts == 1 && ! lineIsAlive(service),
               "idle expiry reported successful delivery of blocked Data");
    twfRequireOwnedLineReclaimed(service, "detached expiry");
    idleFixtureTeardown(&fixture);
}

static void casePayloadAfterWorkerStopCannotReopenInventory(void)
{
    twfSetCase("MuxServer final borrowed-parent payload cannot recreate a drained child inventory");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 600, kMuxFlagOpen, 0, 0);
    twfRequire(wloopRequestQuiesce(fixture.env.loop), "failed to request shutdown");
    muxTestStopWorker(fixture.mux, &fixture.env.worker);
    memoryZero(&fixture.trace, sizeof(fixture.trace));

    // A late submission must be refused without entering the borrowed parent.
    twfRequire(submitFrame(&fixture, 601, kMuxFlagOpen, 0, 0) == kTunnelPayloadRefused,
               "late Open passed dispatch after worker Stop");
    sendFrame(&fixture, 601, kMuxFlagData, 1, 0x71);
    muxserver_tstate_t *ts     = tunnelGetState(fixture.mux);
    muxserver_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
    twfRequireEqualU32(fixture.trace.len, 0, "post-stop payload started new MUX work");
    twfRequire(ts->worker_states[0].child_idle_table == NULL, "post-stop Open recreated the idle table");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 0, "post-stop Open reserved another child");
    twfRequire(parent->children_count == 0 && tunnelInputBytes(parent->t, parent->l, true) == 0,
               "post-stop payload retained a child or input bytes");
    twfRequire(lineIsAlive(fixture.parent_l), "MUX destroyed the borrowed parent");
    twfRequireNoLeakedBuffers();
    idleFixtureTeardown(&fixture);
}

static void caseQuiescenceRefusesPayload(bool parent_input, bool paused)
{
    twfSetCase("Dispatch refuses MuxServer payload after worker quiescence");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    sendFrame(&fixture, 610, kMuxFlagOpen, 0, 0);
    muxserver_lstate_t *child = findChild(&fixture, 610);
    if (paused)
        tunnelHoldPressure(fixture.next, child->l, true);
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    muxTestQuiesceWorker(fixture.mux, &fixture.env.worker);

    if (parent_input)
    {
        sendFrame(&fixture, 610, kMuxFlagData, 0, 0);
        sendFrame(&fixture, 610, kMuxFlagData, 1, 0x71);
        sendFrame(&fixture, 610, kMuxFlagFlowPause, 0, 0);
        sendFrame(&fixture, 610, kMuxFlagFlowResume, 0, 0);
        twfRequire(submitFrame(&fixture, 611, kMuxFlagOpen, 0, 0) == kTunnelPayloadRefused,
                   "late Open passed dispatch after quiescence");
    }
    else
    {
        sbuf_t *buf = bufferpoolGetLargeBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        sbufWriteUI8(buf, 0x71);
        twfRequire(tunnelSubmitPayload(fixture.next, child->l, false, buf, NULL, NULL) == kTunnelPayloadRefused,
                   "late service data passed dispatch after quiescence");
    }

    twfRequireEqualU32(fixture.trace.len, 0, "quiesced payload emitted MUX callbacks");
    twfRequire(! child->child_has_payload_activity && ! child->child_flow.peer_flow_paused &&
                   tunnelConsumerPaused(fixture.mux, child->l, true) == paused,
               "quiesced payload refreshed idle or flow-control state");
    twfRequire(lineQueuedCost(child->l, true).charge == 0 &&
                   muxChildQueueUsage(child->parent->parent_state).charge == 0 &&
                   lineQueuedPayloadCount(child->l, true) == 0,
               "quiesced payload retained child buffers or charge");
    twfRequire(child->parent->children_count == 1 && tunnelInputBytes(child->parent->t, child->parent->l, true) == 0,
               "quiesced payload admitted another child or retained input bytes");
    twfRequire(! lineInputCost(child->l, false).charge, "quiesced writer retained late input");
    idleFixtureTeardown(&fixture);
}

static line_t *g_shutdown_sibling;
static bool    g_shutdown_parent;

static void shutdownParent(tunnel_t *prev, line_t *parent)
{
    tunnelCloseFrom(prev, parent);
}

static void shutdownChildCleanup(tunnel_t *t, line_t *child_l, line_cleanup_reason_t reason)
{
    serviceCleanup(t, child_l, reason);
    if (g_shutdown_parent)
    {
        g_shutdown_parent = false;
        tunnelDownstreamEst(g_idle_fixture->prev, g_idle_fixture->parent_l);
    }

    if (g_shutdown_sibling != NULL)
    {
        line_t *sibling    = g_shutdown_sibling;
        g_shutdown_sibling = NULL;
        twfRequire(sibling != child_l && lineCanStartWork(sibling, t), "expected an idle sibling during cleanup");
        tunnelCloseFrom(t, sibling);
        twfRequire(sibling->aborting, "sibling close during drain did not become Abort");
    }
}

static void caseShutdownFullInventory(unsigned order, unsigned reentrant)
{
    twfSetCase("MuxServer shutdown drains parsed-Open children in either owner order");
    muxserver_idle_fixture_t fixture;
    idleFixtureSetup(&fixture);
    line_t             *children[4];
    muxserver_tstate_t *ts = tunnelGetState(fixture.mux);
    for (unsigned i = 0; i < 4; ++i)
    {
        sendFrame(&fixture, 700 + i, kMuxFlagOpen, 0, 0);
        muxserver_lstate_t *child = findChild(&fixture, 700 + i);
        children[i]               = child->l;
        lineRef(children[i]);
        if (i == 0 || i == 3)
            tunnelHoldUpstreamInput(fixture.next, children[i]);
        if (i != 1)
        {
            sendFrame(&fixture, 700 + i, kMuxFlagData, i == 2 ? 0 : 1, 0x71);
        }
        if (i == 0)
        {
            closeIdleParent(&fixture);
            startIdleParent(&fixture);
        }
    }
    twfRequireEqualU32(ts->worker_states[0].reactive.blocked_count, 1, "mixed fixture lost detached child");
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    fixture.next->onLineCleanup = shutdownChildCleanup;
    fixture.prev->fnEstD        = shutdownParent;
    muxTestQuiesceWorker(fixture.mux, &fixture.env.worker);
    twfRequire(linePayloadParked(children[0], true) && linePayloadParked(children[3], true),
               "service holds did not survive quiescence");
    // Dispatch marks both parked children before running either cleanup.
    // Only an idle sibling remains eligible for a reentrant close.
    if (reentrant == 1)
        g_shutdown_sibling = children[1];
    g_shutdown_parent = reentrant == 2;
    twfDrainWorkerDispatch(&fixture.env.worker);
    twfRequire(! lineIsAlive(children[0]) && ! lineIsAlive(children[3]), "dispatch retained a parked service");
    if (order == 1)
        closeIdleParent(&fixture);
    if (order == 2)
        tunnelCloseFrom(fixture.next, children[2]);
    muxserverTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    for (unsigned i = 0; i < 4; ++i)
    {
        twfRequire(! lineIsAlive(children[i]), "worker drain retained an owned child");
        twfRequireLineStateZeroed(children[i], fixture.mux, "worker drain retained child state");
        twfReleaseObservedLine(children[i]);
    }
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count), 0, "worker drain retained slots");
    twfRequire(ts->worker_states[0].child_idle_table == NULL, "worker drain retained idle table");
    twfRequire(ts->worker_states[0].detached_registry.head == NULL &&
                   bufferbudgetGetUsage(&ts->worker_states[0].detached_registry.queue_budget).charge == 0,
               "worker drain retained detached accounting");
    twfRequire(! g_shutdown_sibling, "sibling shutdown cleanup did not run");
    if (reentrant == 2)
    {
        twfRequire(! g_shutdown_parent && lineIsAlive(fixture.parent_l), "late Est entered the carrier during drain");
        closeIdleParent(&fixture);
    }
    if (fixture.parent_l != NULL)
    {
        muxserver_lstate_t *parent = lineGetState(fixture.parent_l, fixture.mux);
        twfRequire(lineIsAlive(fixture.parent_l) && parent->l == fixture.parent_l,
                   "MUX destroyed borrowed parent or its state before owner Finish");
        twfRequire(parent->children_count == 0 && muxChildQueueUsage(parent->parent_state).charge == 0 &&
                       mux_child_map_t_size(&parent->parent_state->child_map) == 0,
                   "worker drain retained parent membership or charge");
    }
    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    twfRequireEqualU32(fixture.trace.len, 0, "shutdown emitted ordinary flow");
    twfRequireEqualU32(fixture.aborts, 4, "shutdown lost or repeated child Abort");
    muxserverTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    idleFixtureTeardown(&fixture);
}

static void caseWorkerDrainIsLocal(void)
{
    twfSetCase("MuxServer drains only the supplied worker before checking aggregate slots");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kIdleBufferSize, kMuxFrameLength * 2U);
    master_pool_t *large       = masterpoolCreateWithCapacity(8);
    master_pool_t *small       = masterpoolCreateWithCapacity(8);
    master_pool_t *medium      = masterpoolCreateWithCapacity(8);
    master_pool_t *splice      = masterpoolCreateWithCapacity(8);
    buffer_pool_t *second_pool = bufferpoolCreate(large,
                                                  medium,
                                                  small,
                                                  4,
                                                  kIdleBufferSize,
                                                  MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                                  1024,
                                                  min((uint32_t) (kIdleBufferSize), (uint32_t) SPLICE_PAYLOAD_LIMIT),
                                                  kIdleBufferSize);
    bufferpoolUpdateAllocationPaddings(
        second_pool, kMuxFrameLength * 2U, kMuxFrameLength * 2U, kMuxFrameLength * 2U, kMuxFrameLength * 2U);
    wloop_t       *second_loop   = wloopCreate(WLOOP_FLAG_AUTO_FREE, second_pool, 1);
    buffer_pool_t *pools[2]      = {env.pool, second_pool};
    wloop_t       *loops[2]      = {env.loop, second_loop};
    worker_t       workers[2]    = {env.worker, {.wid = 1, .buffer_pool = second_pool, .loop = second_loop}};
    GSTATE.workers_count         = 2;
    GSTATE.workers               = workers;
    GSTATE.shortcut_buffer_pools = pools;
    GSTATE.shortcut_loops        = loops;
    twf_trace_t trace            = {0};
    tunnel_t   *mux              = tunnelCreate(
        NULL, sizeof(muxserver_tstate_t) + 2 * sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    tunnel_t *next = twfCreateNextTunnel(&trace);
    tunnel_t *prev = twfCreatePrevTunnel(&trace);
    tunnelBind(prev, mux);
    tunnelBind(mux, next);
    muxserver_tstate_t *ts            = tunnelGetState(mux);
    ts->workers_count                 = 2;
    ts->limits                        = muxGetDefaultLimits(kRamProfileM1Memory, false);
    muxserverTestBind(mux);
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        bufferbudgetInit(&ts->worker_states[wid].detached_registry.queue_budget,
                         (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
        bufferbudgetInit(&ts->worker_states[wid].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    }
    ts->max_live_children             = 2;
    ts->initial_child_idle_timeout_ms = 60000;
    tunnel_chain_t *chain             = twfChainCreateForWorkers((tunnel_t *[]) {prev, mux, next}, 3, false, 2);
    line_t         *parents[2];
    line_t         *children[2];
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        parents[wid] = twfObservedLine(prev);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parents[wid]), IP_PROTO_TCP);
        tunnelNextUpstreamInit(prev, parents[wid]);
        children[wid]              = twfObservedLine(mux);
        muxserver_lstate_t *parent = lineGetState(parents[wid], mux);
        muxserver_lstate_t *child  = lineGetState(children[wid], mux);
        muxserverLinestateInitialize(mux, child, children[wid], true, 1);
        twfRequire(muxserverTryReserveLiveChildSlot(ts, 2), "failed to reserve multi-worker child");
        child->child_slot_reserved = true;
        twfRequire(muxserverEnsureChildIdleTable(mux, child->l), "failed to create the worker's child idle table");
        twfRequire(muxserverArmChildIdle(mux, child), "failed to register child idle timeout");
        twfRequire(muxJoinConnection(parent, child), "failed to attach the child receive direction");
        tunnelNextUpstreamInit(mux, children[wid]);
        muxWatchChild(child);
    }
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        twfBeginWorkerQuiesce(&workers[wid]);
        muxserverTunnelOnWorkerQuiesce(mux, wid, wwLifecycleProcessShutdown());
    }
    testWorkerBindWID(0);
    twfDrainWorkerDispatch(&workers[0]);
    muxserverTunnelOnWorkerStop(mux, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(children[0]) && lineIsAlive(children[1]), "worker 0 drained another worker's child");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 1, "worker 0 changed worker 1's reservation");
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        if (wid == 1)
            twfDrainWorkerDispatch(&workers[wid]);
        muxserverTunnelOnWorkerStop(mux, wid, wwLifecycleProcessShutdown());
        twfRequire(! lineIsAlive(children[wid]), "worker drain retained a child");
        twfReleaseObservedLine(children[wid]);
        tunnelCloseFrom(prev, parents[wid]);
        twfReleaseObservedLine(parents[wid]);
    }
    testWorkerBindWID(0);
    twfChainDestroy(chain);
    tunnelDestroy(prev);
    muxserverTunnelOnStop(mux, wwLifecycleProcessShutdown());
    tunnelDestroy(mux);
    tunnelDestroy(next);
    wloopDestroy(&second_loop);
    bufferpoolDestroy(second_pool);
    masterpoolDestroy(large);
    masterpoolDestroy(small);
    masterpoolDestroy(medium);
    masterpoolDestroy(splice);
    GSTATE.workers_count         = 1;
    GSTATE.workers               = &env.worker;
    GSTATE.shortcut_buffer_pools = env.pool_shortcut;
    GSTATE.shortcut_loops        = env.loop_shortcut;
    testWorkerBindWID(0);
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    caseOpenLoopAdmission(kMuxIdleTimerStopBeforeAdmission, false);
    caseOpenLoopAdmission(kMuxIdleTimerStopBeforeAdmission, true);
    caseOpenLoopAdmission(kMuxIdleTimerStopAfterAdmission, false);
    caseOpenLoopAdmission(kMuxIdleTimerNoStop, false);
    casePayloadAfterWorkerStopCannotReopenInventory();
    caseQuiescenceRefusesPayload(false, false);
    caseQuiescenceRefusesPayload(true, false);
    caseQuiescenceRefusesPayload(true, true);
    caseWorkerDrainIsLocal();
    caseShutdownFullInventory(0, 1);
    caseShutdownFullInventory(0, 2);
    caseShutdownFullInventory(1, false);
    caseShutdownFullInventory(2, false);
    caseNaturalExpiryDetachesBeforeAddressReuse();
    caseDrainCallbackSkipsSecondRemoval();
    casePartialBodyIdle(false, false);
    casePartialBodyIdle(true, false);
    casePartialBodyIdle(false, true);
    casePartialBodyIdle(true, true);
    caseIdleActivityAndSiblingIsolation();
    caseOutgoingDataIndependentlyPromotes();
    caseDetachedActualIdleExpirySendsNoParentClose();
    puts("muxserver_idle_lifecycle_test: all cases passed");
    return 0;
}
