/*
 * Covers: MuxClient capacity dispatch, parent memory reservations, monotonic rotation,
 * embedded worker state, worker/instance isolation, and idle-table parent health.
 * Cases: caseCounterParentRetiresOnlyOnNextSelection, caseTimerParentRetiresOnlyOnNextSelection,
 * caseHardCapIndependentOfMode, caseFixedParentsBalanceRejectAndReuse,
 * caseServerCloseTargetsOnlyIndexedChild, caseProductionHashDispatchAtScale, caseShutdownInventory,
 * caseInitClosesInventoriedParent; the driver lists the remaining cases
 * Limits: Worker identities are simulated on one OS thread. Platform/feature
 * branches remain conditional; these fixtures establish no throughput behavior.
 * CTest: waterwall.muxclient_capacity_dispatch_unit
 */
#include "MuxClient/structure.h"
#include "fixtures/payload_gate.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"

#include "MuxCommon/credit/wire.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "mux_idle_timer_admission_fixture.h"
#include "mux_selector_cases.h"
#include "muxclient_fixture.h"

enum
{
    kClientTestBufferSize   = 64 * 1024,
    kClientInitialChildren  = 16,
    kClientDispatchChildren = 2048,
};

typedef struct muxclient_capacity_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_chain_t  *chain;
    tunnel_t        *prev;
    tunnel_t        *mux;
    tunnel_t        *next;
    line_t         **children;
    uint32_t         child_count;
    uint32_t         child_capacity;
    uint32_t         quiet_data;
    uint32_t         quiet_finishes;
    uint32_t         quiet_parent_payloads;
    uint32_t         quiet_parent_finishes;
} muxclient_capacity_fixture_t;

static muxclient_capacity_fixture_t *g_client_fixture = NULL;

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

static void fixtureTrackChild(muxclient_capacity_fixture_t *fixture, line_t *child_l)
{
    if (fixture->child_count == fixture->child_capacity)
    {
        uint32_t new_capacity = fixture->child_capacity == 0 ? kClientInitialChildren : fixture->child_capacity * 2U;
        line_t **new_children = memoryAllocate(sizeof(*new_children) * new_capacity);
        twfRequire(new_children != NULL, "failed to grow the MuxClient borrowed-child registry");
        if (fixture->child_count != 0)
        {
            memoryCopy(new_children, fixture->children, sizeof(*new_children) * fixture->child_count);
        }
        memoryFree(fixture->children);
        fixture->children       = new_children;
        fixture->child_capacity = new_capacity;
    }
    lineRef(child_l);
    fixture->children[fixture->child_count++] = child_l;
}

static void fixtureBind(muxclient_capacity_fixture_t *fixture)
{
    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->mux != NULL, "failed to create the MuxClient capacity fixture tunnel");
    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->next);

    muxclientTestBind(fixture->mux);
    fixture->chain   = twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->mux, fixture->next}, 3, false);
    g_client_fixture = fixture;
}

static void fixtureSetup(muxclient_capacity_fixture_t *fixture, uint8_t mode, uint32_t fixed_count)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kClientTestBufferSize, kMuxFrameLength * 2U);
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxclient_tstate_t) + sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));

    muxclient_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->concurrency_mode              = mode;
    ts->concurrency_duration          = 1000;
    ts->concurrency_capacity          = 2;
    ts->fixed_connections_count       = fixed_count;
    ts->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->limits.max_children                  = 16;
    ts->workers_count                 = 1;
    fixtureBind(fixture);
    bufferbudgetInit(&ts->worker_states[0].detached_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_loss_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});

    if (mode == kConcurrencyModeFixedConnectionsCount)
    {
        ts->fixed_parent_lines        = memoryAllocateZero(sizeof(*ts->fixed_parent_lines) * fixed_count);
        twfRequire(ts->fixed_parent_lines != NULL, "failed to allocate MuxClient fixed-parent selection state");
    }
}

static line_t *fixtureOpenChild(muxclient_capacity_fixture_t *fixture)
{
    line_t *child_l = lineCreateForTunnel(fixture->prev, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child_l), IP_PROTO_TCP);
    fixtureTrackChild(fixture, child_l);
    tunnelNextUpstreamInit(fixture->prev, child_l);
    muxclient_tstate_t *ts = tunnelGetState(fixture->mux);
    if (ts->flow_control == kMuxCredit)
        muxTestSettle();
    return child_l;
}

static void fixtureFinishChild(muxclient_capacity_fixture_t *fixture, line_t *child_l)
{
    if (lineCanStartWork(child_l, fixture->prev))
        tunnelCloseFrom(fixture->prev, child_l);
}

static void fixtureTeardown(muxclient_capacity_fixture_t *fixture)
{
    muxTestDrainWorker(fixture->mux, &fixture->env.worker);
    for (uint32_t i = 0; i < fixture->child_count; ++i)
    {
        line_t *child_l = fixture->children[i];
        fixtureFinishChild(fixture, child_l);
        twfRequireLineStateZeroed(child_l, fixture->mux, "MuxClient teardown retained borrowed-child state");
        twfReleaseObservedLine(child_l);
    }

    muxclient_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32(ts->worker_states[0].detached_child_count, 0, "MuxClient fixture retained detached children");
    twfRequire(bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge == 0,
               "MuxClient fixture retained detached bytes");
    muxclientTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    twfRequire(ts->worker_states[0].stall_retired_parents == 0, "shutdown retained stalled-parent accounting");

    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);

    memoryFree(fixture->children);
    tunnelDestroy(fixture->prev);
    muxclientTunnelDestroy(fixture->mux, wwLifecycleProcessShutdown());
    tunnelDestroy(fixture->next);
    g_client_fixture = NULL;
    twfWorkerEnvTeardown(&fixture->env);
}

static void sendParentFrame(muxclient_capacity_fixture_t *fixture, line_t *parent_l, mux_cid_t cid, uint8_t flags,
                            uint8_t body)
{
    const uint32_t length = flags == kMuxFlagData ? 1U : 0U;
    sbuf_t        *frame  = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(frame, kMuxFrameLength + length);
    writeFrameHeader(sbufGetMutablePtr(frame), length, flags, cid);
    if (length != 0)
    {
        sbufGetMutablePtr(frame)[kMuxFrameLength] = body;
    }
    tunnelPrevDownstreamPayload(fixture->next, parent_l, frame);
}

static void caseCounterParentRetiresOnlyOnNextSelection(void)
{
    twfSetCase("MuxClient counter parent retires only when another child requests capacity");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, kConcurrencyModeCounter, 0);
    muxclient_tstate_t *ts   = tunnelGetState(fixture.mux);
    ts->limits.max_children  = 16;
    ts->concurrency_capacity = 2;

    line_t             *first_child  = fixtureOpenChild(&fixture);
    line_t             *second_child = fixtureOpenChild(&fixture);
    muxclient_lstate_t *first_ls     = lineGetState(first_child, fixture.mux);
    line_t             *first_parent = first_ls->parent->l;
    muxclient_lstate_t *parent_ls    = first_ls->parent;
    muxclient_lstate_t *second_ls    = lineGetState(second_child, fixture.mux);
    twfRequire(second_ls->parent == parent_ls, "counter capacity split children before exhaustion");
    twfRequire(! parent_ls->selection_retired && ts->worker_states[0].selectable_parent == first_parent,
               "counter parent retired before another selection was needed");

    line_t             *third_child = fixtureOpenChild(&fixture);
    muxclient_lstate_t *third_ls    = lineGetState(third_child, fixture.mux);
    line_t             *new_parent  = third_ls->parent->l;
    twfRequire(parent_ls->selection_retired, "counter-exhausted parent was not retired on the next selection");
    twfRequire(new_parent != first_parent && ts->worker_states[0].selectable_parent == new_parent,
               "counter mode selected its retired parent again");

    fixtureFinishChild(&fixture, first_child);
    twfRequireEqualU32(parent_ls->children_count, 1, "counter parent closed before its final child left");
    const uint32_t parent_finishes_before = fixture.trace.next_finish;
    fixtureFinishChild(&fixture, second_child);
    twfRequireEqualU32(fixture.trace.next_finish,
                       parent_finishes_before + 1U,
                       "retired counter parent did not close through the owned-parent path");
    twfRequire(ts->worker_states[0].selectable_parent == new_parent,
               "retired parent close displaced the replacement selection");
    fixtureTeardown(&fixture);
}

static void caseTimerParentRetiresOnlyOnNextSelection(void)
{
    twfSetCase("MuxClient timer parent retires only when another child requests capacity");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, kConcurrencyModeTimer, 0);
    muxclient_tstate_t *ts = tunnelGetState(fixture.mux);

    line_t             *first_child  = fixtureOpenChild(&fixture);
    muxclient_lstate_t *first_ls     = lineGetState(first_child, fixture.mux);
    muxclient_lstate_t *parent_ls    = first_ls->parent;
    line_t             *first_parent = parent_ls->l;
    parent_ls->creation_epoch        = 0;
    ts->concurrency_duration         = 1;
    twfRequire(! parent_ls->selection_retired && ts->worker_states[0].selectable_parent == first_parent,
               "expired timer parent retired without a selection request");

    line_t             *second_child = fixtureOpenChild(&fixture);
    muxclient_lstate_t *second_ls    = lineGetState(second_child, fixture.mux);
    line_t             *new_parent   = second_ls->parent->l;
    twfRequire(parent_ls->selection_retired, "expired timer parent was not retired on the next selection");
    twfRequire(new_parent != first_parent && ts->worker_states[0].selectable_parent == new_parent,
               "timer mode selected its retired parent again");

    const uint32_t parent_finishes_before = fixture.trace.next_finish;
    fixtureFinishChild(&fixture, first_child);
    twfRequireEqualU32(fixture.trace.next_finish,
                       parent_finishes_before + 1U,
                       "retired timer parent did not close when its final child left");
    fixtureTeardown(&fixture);
}

static void caseTimerRotationIgnoresWallClock(void)
{
    twfSetCase("timer parent rotation follows elapsed monotonic time across wall clock jumps");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeTimer, 0);
    f.env.loop->cur_hrtime     = 1000000;
    f.env.loop->cur_time_ms    = 100000;
    line_t             *first  = fixtureOpenChild(&f);
    muxclient_lstate_t *parent = ((muxclient_lstate_t *) lineGetState(first, f.mux))->parent;
    twfRequire(parent->creation_epoch == 1000, "parent creation time did not use the monotonic clock");
    f.env.loop->cur_hrtime = 1999000;
    f.env.loop->cur_time_ms += 3600000;
    line_t *second = fixtureOpenChild(&f);
    twfRequire(((muxclient_lstate_t *) lineGetState(second, f.mux))->parent == parent && ! parent->selection_retired,
               "forward wall-clock adjustment rotated a parent before its elapsed duration");
    f.env.loop->cur_hrtime  = 2000000;
    f.env.loop->cur_time_ms = 1;
    line_t *third           = fixtureOpenChild(&f);
    twfRequire(((muxclient_lstate_t *) lineGetState(third, f.mux))->parent != parent && parent->selection_retired,
               "backward wall-clock adjustment postponed elapsed parent rotation");
    fixtureTeardown(&f);
}

static void caseIdleParentParserRetirement(void)
{
    twfSetCase("timer rotation retires an idle carrier with a read parked behind a parser yield");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeTimer, 0);
    muxclient_tstate_t *ts      = tunnelGetState(f.mux);
    ts->concurrency_duration    = 60000;
    line_t             *child   = fixtureOpenChild(&f);
    muxclient_lstate_t *parent  = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    line_t             *carrier = parent->l;
    lineRef(carrier);
    fixtureFinishChild(&f, child);
    twfRequire(lineCanStartWork(carrier, f.mux) && ! parent->children_count && ! tunnelPayloadPending(carrier, true),
               "timer carrier did not remain idle after its last child");

    // The parser consumes 64 frames and holds the next read until its own turn.
    sbuf_t *batch = bufferpoolGetLargeBuffer(f.env.pool);
    for (unsigned i = 0; i < 65; ++i)
        writeFrameHeader(sbufAppendSpaceInPlace(batch, kMuxFrameLength), 0, kMuxFlagClose, 1);
    tunnelPrevDownstreamPayload(f.next, carrier, batch);
    sendParentFrame(&f, carrier, 1, kMuxFlagClose, 0);
    twfRequire(linePayloadParked(carrier, false), "the second carrier read did not park behind the parser");

    f.env.loop->cur_hrtime = (parent->creation_epoch + ts->concurrency_duration) * 1000U;
    line_t *fresh          = fixtureOpenChild(&f);
    muxTestSettle();
    twfRequire(! lineIsAlive(carrier) && ! carrier->aborting && f.trace.next_finish == 1 &&
                   lineCanStartWork(fresh, f.mux) && f.trace.next_init == 2,
               "rotation left the old carrier waiting on a parser that can no longer run");
    lineUnref(carrier);
    fixtureTeardown(&f);
}

static void caseEmbeddedWorkerStates(void)
{
    twfSetCase("MuxClient constructor initializes state through the highest worker slot");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kClientTestBufferSize, kMuxFrameLength * 2U);
    GSTATE.workers_count                = 4;
    const uint32_t previous_ram_profile = GSTATE.ram_profile;
    GSTATE.ram_profile                  = kRamProfileL2Memory;
    node_t node                         = {0};
    node.node_settings_json             = cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":16}");
    twfRequire(node.node_settings_json != NULL, "failed to construct MuxClient settings");
    tunnel_t *mux = muxclientTunnelCreate(&node);
    twfRequire(mux != NULL, "MuxClient constructor rejected four inline worker slots");
    muxclient_tstate_t *ts    = tunnelGetState(mux);
    const uintptr_t     start = (uintptr_t) ts;
    const uintptr_t     first = (uintptr_t) &ts->worker_states[0];
    const uintptr_t     end   = (uintptr_t) &ts->worker_states[4];
    twfRequire(first == start + offsetof(muxclient_tstate_t, worker_states) && end <= start + mux->tstate_size &&
                   ts->workers_count == 4,
               "inline worker array does not fit the tunnel allocation");
    muxclient_worker_state_t zero;
    memoryZero(&zero, sizeof(zero));
    muxReactiveWorkerInit(&zero.reactive);
    bufferbudgetInit(&zero.detached_queue_budget, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    bufferbudgetInit(&zero.pending_loss_queue_budget, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    for (wid_t wid = 0; wid < 4; ++wid)
        twfRequire(memcmp(&ts->worker_states[wid], &zero, sizeof(zero)) == 0,
                   "constructor did not initialize an embedded worker state");
    ts->worker_states[3].next_parent_id = 7;
    twfRequire(ts->worker_states[2].next_parent_id == 0 && ts->worker_states[3].next_parent_id == 7,
               "highest worker slot overlaps its neighbor");
    muxclientTunnelDestroy(mux, wwLifecycleStartupRollback());
    cJSON_Delete(node.node_settings_json);
    GSTATE.workers_count = 1;
    GSTATE.ram_profile   = previous_ram_profile;
    twfWorkerEnvTeardown(&env);
}

static void caseHardCapIndependentOfMode(uint8_t mode, const char *case_name)
{
    twfSetCase(case_name);
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, mode, 0);
    muxclient_tstate_t *ts   = tunnelGetState(fixture.mux);
    ts->limits.max_children  = 2;
    ts->concurrency_capacity = UINT32_MAX;
    ts->concurrency_duration = UINT32_MAX;

    line_t             *first_child  = fixtureOpenChild(&fixture);
    line_t             *second_child = fixtureOpenChild(&fixture);
    muxclient_lstate_t *first_ls     = lineGetState(first_child, fixture.mux);
    muxclient_lstate_t *second_ls    = lineGetState(second_child, fixture.mux);
    muxclient_lstate_t *old_parent   = first_ls->parent;
    line_t             *old_parent_l = old_parent->l;
    twfRequire(second_ls->parent == old_parent, "the first two children did not share the selected parent");
    twfRequireEqualU32(old_parent->children_count, 2, "the selected parent did not reach the exact hard cap");
    twfRequire(! old_parent->selection_retired && ts->worker_states[0].selectable_parent == old_parent_l,
               "the parent retired merely because its second child reached the cap");

    line_t             *third_child = fixtureOpenChild(&fixture);
    muxclient_lstate_t *third_ls    = lineGetState(third_child, fixture.mux);
    muxclient_lstate_t *new_parent  = third_ls->parent;
    twfRequire(old_parent->selection_retired, "the capped parent did not retire when new capacity was requested");
    twfRequire(new_parent != old_parent && ts->worker_states[0].selectable_parent == new_parent->l,
               "the third child reused the capped or retired parent");

    fixtureFinishChild(&fixture, first_child);
    twfRequireEqualU32(old_parent->children_count, 1, "closing one old child changed the wrong parent count");
    line_t             *fourth_child = fixtureOpenChild(&fixture);
    muxclient_lstate_t *fourth_ls    = lineGetState(fourth_child, fixture.mux);
    twfRequire(fourth_ls->parent == new_parent && fourth_ls->parent != old_parent,
               "selection returned to a retired parent after it fell below the hard cap");

    const uint32_t parent_finishes_before = fixture.trace.next_finish;
    fixtureFinishChild(&fixture, second_child);
    twfRequireEqualU32(fixture.trace.next_finish,
                       parent_finishes_before + 1U,
                       "retired parent's final child did not close it through the owned-parent path");
    twfRequire(ts->worker_states[0].selectable_parent == new_parent->l,
               "retired parent destruction displaced the current replacement parent");
    fixtureTeardown(&fixture);
}

static void caseFixedParentsBalanceRejectAndReuse(void)
{
    twfSetCase("MuxClient fixed mode balances, rejects when full, and reuses released capacity");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, kConcurrencyModeFixedConnectionsCount, 3);
    muxclient_tstate_t *ts = tunnelGetState(fixture.mux);
    ts->limits.max_children = 2;

    line_t *admitted[6];
    for (uint32_t i = 0; i < ARRAY_SIZE(admitted); ++i)
    {
        admitted[i] = fixtureOpenChild(&fixture);
    }
    twfRequireEqualU32(fixture.trace.next_init, 3, "fixed mode did not create exactly its configured parent count");
    for (uint32_t i = 0; i < 3; ++i)
    {
        line_t *parent_l = ts->fixed_parent_lines[i];
        twfRequire(parent_l != NULL, "fixed mode left a configured parent slot empty");
        muxclient_lstate_t *parent_ls = lineGetState(parent_l, fixture.mux);
        twfRequireEqualU32(
            parent_ls->children_count, 2, "fixed mode did not fill every eligible parent before refusing");
    }

    line_t *rejected = fixtureOpenChild(&fixture);
    twfRequireLineStateZeroed(rejected, fixture.mux, "all-full fixed mode initialized a rejected child");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "all-full fixed mode did not Finish the new borrowed child");
    twfRequireEqualU32(fixture.trace.next_init, 3, "all-full fixed mode created an extra parent");

    muxclient_lstate_t *released_child_ls = lineGetState(admitted[0], fixture.mux);
    line_t             *released_parent   = released_child_ls->parent->l;
    fixtureFinishChild(&fixture, admitted[0]);
    muxclient_lstate_t *released_parent_ls = lineGetState(released_parent, fixture.mux);
    twfRequireEqualU32(released_parent_ls->children_count, 1, "fixed parent lost more than the closed child");

    line_t             *replacement    = fixtureOpenChild(&fixture);
    muxclient_lstate_t *replacement_ls = lineGetState(replacement, fixture.mux);
    twfRequire(replacement_ls->parent->l == released_parent,
               "fixed mode did not choose the only parent below its child cap");
    twfRequireEqualU32(released_parent_ls->children_count, 2, "fixed mode did not reuse released child capacity");
    twfRequireEqualU32(fixture.trace.next_init, 3, "fixed capacity reuse created another parent");
    fixtureTeardown(&fixture);
}

static void caseServerCloseTargetsOnlyIndexedChild(void)
{
    twfSetCase("MuxClient server Close removes only the indexed CID and preserves ordered Data");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(fixture.mux);
    ts->limits.max_children = 8;

    line_t             *first      = fixtureOpenChild(&fixture);
    line_t             *second     = fixtureOpenChild(&fixture);
    line_t             *third      = fixtureOpenChild(&fixture);
    muxclient_lstate_t *first_ls   = lineGetState(first, fixture.mux);
    muxclient_lstate_t *second_ls  = lineGetState(second, fixture.mux);
    muxclient_lstate_t *third_ls   = lineGetState(third, fixture.mux);
    muxclient_lstate_t *parent_ls  = first_ls->parent;
    line_t             *parent_l   = parent_ls->l;
    const mux_cid_t     second_cid = second_ls->connection_id;
    const mux_cid_t     third_cid  = third_ls->connection_id;
    first_ls->open_frame_submitted  = true;
    second_ls->open_frame_submitted = true;
    third_ls->open_frame_submitted  = true;

    sendParentFrame(&fixture, parent_l, second_cid, kMuxFlagClose, 0);
    twfRequireLineStateZeroed(second, fixture.mux, "server Close retained the indexed borrowed child");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "server Close did not Finish exactly one borrowed child");
    twfRequireEqualU32(parent_ls->children_count, 2, "server Close changed sibling membership");
    twfRequire(muxFindChildByConnectionId(parent_ls, first_ls->connection_id) == first_ls,
               "server Close removed the first sibling");
    twfRequire(muxFindChildByConnectionId(parent_ls, third_cid) == third_ls, "server Close removed the third sibling");

    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, fixture.prev, third, false);
    sendParentFrame(&fixture, parent_l, third_cid, kMuxFlagData, 0xA8);
    sendParentFrame(&fixture, parent_l, third_cid, kMuxFlagClose, 0);
    twfRequireLineStateZeroed(third, fixture.mux, "server Close kept the borrowed endpoint");
    twfRequire(! muxFindChildByConnectionId(parent_ls, third_cid) && linePayloadParked(third, false) &&
                   lineQueuedCost(third, false).bytes == 1 && lineHasCloseDeadline(third),
               "server Close kept a CID routable or lost charged data");
    tunnelResumeInput(fixture.prev, third, false);
    twfRequire(! fixture.trace.prev_payload && linePayloadParked(third, false),
               "late Resume reopened a closed edge or released the receiver's gate");
    twfReleasePayload(&gate);
    twfRequire(fixture.trace.prev_payload == 1 && ! lineIsAlive(third),
               "blocked data failed to drain ahead of local Finish");
    twfRequireEqualU32(fixture.trace.prev_finish, 2, "peer-draining child did not Finish exactly once");

    sendParentFrame(&fixture, parent_l, first_ls->connection_id, kMuxFlagData, 0xA7);
    twfRequireEqualU32(fixture.trace.prev_payload, 2, "surviving sibling stopped receiving Data");
    fixtureTeardown(&fixture);
}

static uint8_t dispatchByte(mux_cid_t cid)
{
    return (uint8_t) ((cid * 33U + 7U) & 0xFFU);
}

static input_result_t quietChildPayload(tunnel_t *prev, line_t *child_l, input_t *input)
{
    sbuf_t                       *buf = inputTake(input);
    discard                       prev;
    muxclient_capacity_fixture_t *fixture  = g_client_fixture;
    muxclient_lstate_t           *child_ls = lineGetState(child_l, fixture->mux);
    twfRequireEqualU32(sbufGetLength(buf), 1, "production hash dispatch delivered the wrong Data length");
    twfRequire(((const uint8_t *) sbufGetRawPtr(buf))[0] == dispatchByte(child_ls->connection_id),
               "production hash dispatch delivered Data to the wrong CID");
    ++fixture->quiet_data;
    lineReuseBuffer(child_l, buf);
    return kInputReady;
}

static void quietChildFinish(tunnel_t *prev, line_t *child_l)
{
    discard prev;
    twfRequireLineStateZeroed(
        child_l, g_client_fixture->mux, "production Close notified the child before removing its index state");
    ++g_client_fixture->quiet_finishes;
}

static input_result_t quietParentPayload(tunnel_t *next, line_t *parent_l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard next;
    ++g_client_fixture->quiet_parent_payloads;
    lineReuseBuffer(parent_l, buf);
    return kInputReady;
}

static void quietParentFinish(tunnel_t *next, line_t *parent_l)
{
    discard next;
    discard parent_l;
    ++g_client_fixture->quiet_parent_finishes;
}

static void quietChildEst(tunnel_t *prev, line_t *child)
{
    twfRequire(lineCanStartWork(child, prev), "scalable child Est ran after retirement");
}

static void caseProductionHashDispatchAtScale(void)
{
    twfSetCase("MuxClient production parser dispatches thousands of non-sequential CIDs through its hash index");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, kConcurrencyModeFixedConnectionsCount, 1);
    muxclient_tstate_t *ts = tunnelGetState(fixture.mux);
    ts->limits.max_children = kClientDispatchChildren + 1U;

    fixture.prev->fnPayloadD = quietChildPayload;
    fixture.prev->fnFinishD  = quietChildFinish;
    fixture.next->fnPayloadU = quietParentPayload;
    fixture.next->fnFinishU  = quietParentFinish;

    fixture.prev->fnEstD = quietChildEst;
    line_t **children = memoryAllocate(sizeof(*children) * kClientDispatchChildren);
    twfRequire(children != NULL, "failed to allocate the scalable child pointer set");
    children[0]                   = fixtureOpenChild(&fixture);
    muxclient_lstate_t *first     = lineGetState(children[0], fixture.mux);
    muxclient_lstate_t *parent_ls = first->parent;
    twfRequire(parent_ls != NULL && first->connection_id == 1, "initial child did not join the new parent");
    line_t *parent_l            = parent_ls->l;
    first->open_frame_submitted = true;
    for (uint32_t i = 1; i < kClientDispatchChildren; ++i)
    {
        const mux_cid_t cid = (i * 104729U) + 17U;
        parent_ls->connection_id     = cid - 1;
        children[i]                  = fixtureOpenChild(&fixture);
        muxclient_lstate_t *child_ls = lineGetState(children[i], fixture.mux);
        twfRequire(child_ls->connection_id == cid && child_ls->parent == parent_ls, "wrong child association");
        child_ls->open_frame_submitted = true;
    }
    twfRequireEqualU32(parent_ls->children_count, kClientDispatchChildren, "scalable setup did not publish every CID");
    twfRequireEqualU32((uint32_t) mux_child_map_t_size(&parent_ls->parent_state->child_map),
                       kClientDispatchChildren,
                       "scalable setup list/map counts disagree");

    for (uint32_t i = 0; i < kClientDispatchChildren; ++i)
    {
        muxclient_lstate_t *child_ls = lineGetState(children[i], fixture.mux);
        sendParentFrame(
            &fixture, parent_l, child_ls->connection_id, kMuxFlagData, dispatchByte(child_ls->connection_id));
        if ((i % 257U) == 0)
        {
            sendParentFrame(&fixture, parent_l, child_ls->connection_id, kMuxFlagFlowPause, 0);
            twfRequire(tunnelConsumerPaused(fixture.prev, children[i], true),
                       "production FlowPause hash dispatch skipped a CID");
            sendParentFrame(&fixture, parent_l, child_ls->connection_id, kMuxFlagFlowResume, 0);
            twfRequire(! tunnelConsumerPaused(fixture.prev, children[i], true),
                       "production FlowResume hash dispatch skipped a CID");
        }
    }
    twfRequireEqualU32(fixture.quiet_data, kClientDispatchChildren, "production Data hash dispatch skipped a CID");

    uint32_t closed = 0;
    for (uint32_t i = 0; i < kClientDispatchChildren; i += 5U)
    {
        muxclient_lstate_t *child_ls = lineGetState(children[i], fixture.mux);
        sendParentFrame(&fixture, parent_l, child_ls->connection_id, kMuxFlagClose, 0);
        ++closed;
    }
    twfRequireEqualU32(fixture.quiet_finishes, closed, "production Close hash dispatch finished the wrong count");
    twfRequireEqualU32(parent_ls->children_count,
                       kClientDispatchChildren - closed,
                       "production Close hash dispatch changed the wrong membership count");
    twfRequireEqualU32((uint32_t) mux_child_map_t_size(&parent_ls->parent_state->child_map),
                       kClientDispatchChildren - closed,
                       "production Close hash dispatch broke list/map agreement");

    memoryFree(children);
    fixtureTeardown(&fixture);
}

static line_t *g_shutdown_other_parent;
static bool    g_shutdown_other_closed;

static input_result_t closeFromEndpoint(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *marker = inputTake(input);
    lineReuseBuffer(line, marker);
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static void shutdownSourceFinish(tunnel_t *t, line_t *child_l)
{
    twfPrevFinish(t, child_l);
    twfRequireLineStateZeroed(child_l, g_client_fixture->mux, "source Finish observed live MUX state");
}

static void shutdownCarrierCleanup(tunnel_t *next, line_t *carrier, line_cleanup_reason_t reason)
{
    twfRequire(reason == kLineCleanupAbort, "carrier received ordinary cleanup during shutdown");
    if (g_shutdown_other_parent == NULL)
        return;

    // Terminal socket cleanup can close a second connection owned by this endpoint.
    line_t *other           = g_shutdown_other_parent;
    g_shutdown_other_parent = NULL;
    if (lineCanStartWork(other, next))
    {
        twfRequire(carrier != other, "retiring carrier accepted independent work");
        tunnelCloseFrom(next, other);
        g_shutdown_other_closed = true;
    }
}

static void shutdownInitFinish(tunnel_t *t, line_t *parent_l)
{
    muxclient_lstate_t *parent = lineGetState(parent_l, g_client_fixture->mux);
    twfRequire(parent->children_count == 1 && parent->child_next != NULL && parent->child_next->parent == parent,
               "carrier Init ran before the first child joined");
    tunnelCloseFrom(t, parent_l);
}

static void caseShutdownInventory(uint8_t mode, unsigned order, unsigned reentrant)
{
    twfSetCase("MuxClient drains real parents independently of selection and source order");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, mode, mode == kConcurrencyModeFixedConnectionsCount ? 3 : 0);
    fixture.prev->fnFinishD      = shutdownSourceFinish;
    muxclient_tstate_t *ts       = tunnelGetState(fixture.mux);
    ts->concurrency_capacity     = 1;
    if (mode == kConcurrencyModeFixedConnectionsCount)
        ts->limits.max_children = 1; // This ownership case requires two distinct parents.
    line_t             *first    = fixtureOpenChild(&fixture);
    muxclient_lstate_t *first_ls = lineGetState(first, fixture.mux);
    line_t             *parent_a = first_ls->parent->l;
    lineRef(parent_a);
    if (mode == kConcurrencyModeTimer)
    {
        first_ls->parent->creation_epoch = 0;
        ts->concurrency_duration         = 1;
    }
    line_t             *second    = fixtureOpenChild(&fixture);
    muxclient_lstate_t *second_ls = lineGetState(second, fixture.mux);
    line_t             *parent_b  = second_ls->parent->l;
    lineRef(parent_b);
    twfRequire(parent_a != parent_b, "shutdown fixture did not create distinct parents");
    if (mode != kConcurrencyModeFixedConnectionsCount)
    {
        twfRequire(first_ls->parent->selection_retired, "old parent was not retired");
        twfRequire(first_ls->parent->parent_state->owned, "retirement removed parent ownership");
    }
    fixture.next->onLineCleanup = shutdownCarrierCleanup;
    if (order != 1)
    {
        tunnelHoldDownstreamInput(fixture.prev, first);
        tunnelHoldDownstreamInput(fixture.prev, second);
        sendParentFrame(&fixture, parent_a, first_ls->connection_id, kMuxFlagData, 7);
        sendParentFrame(&fixture, parent_b, second_ls->connection_id, kMuxFlagData, 9);
    }
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    muxTestDrainWorker(fixture.mux, &fixture.env.worker);
    if (order == 1)
    {
        twfRequire(lineIsAlive(first) && lineIsAlive(second), "dispatch retired idle children before owner Stop");
        fixtureFinishChild(&fixture, first);
        fixtureFinishChild(&fixture, second);
    }
    else if (order == 2)
        tunnelCloseFrom(fixture.next, parent_a);

    twfRequire(first->aborting && second->aborting && ! lineIsAlive(first) && ! lineIsAlive(second),
               "dispatch or source drain failed to abort children");
    g_shutdown_other_closed = false;
    if (reentrant)
    {
        twfRequire(lineIsAlive(parent_a) && lineIsAlive(parent_b) && ts->worker_states[0].owned_parents,
                   "dispatch removed idle carriers before MuxClient Stop");
        // Choose the live sibling or the current carrier, independent of list order.
        line_t *current         = ts->worker_states[0].owned_parents->l;
        g_shutdown_other_parent = reentrant == 2 ? current : (current == parent_a ? parent_b : parent_a);
    }
    muxclientTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(parent_a) && ! lineIsAlive(parent_b), "owner drain left a parent alive");
    twfRequire(ts->worker_states[0].owned_parents == NULL, "owner inventory survived drain");
    twfRequire(ts->worker_states[0].selectable_parent == NULL, "selected parent survived drain");
    twfRequire(! g_shutdown_other_parent && g_shutdown_other_closed == (reentrant == 1),
               "carrier cleanup did not distinguish a live sibling from the retiring carrier");
    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    twfRequireEqualU32(fixture.trace.len, 0, "shutdown delivered ordinary flow");
    muxclientTunnelOnWorkerStop(fixture.mux, 0, wwLifecycleProcessShutdown());
    lineUnref(parent_a);
    lineUnref(parent_b);
    fixtureTeardown(&fixture);
}

static void caseInitClosesInventoriedParent(void)
{
    twfSetCase("MuxClient queued carrier Init failure retires the first child and removes parent ownership");
    muxclient_capacity_fixture_t fixture;
    fixtureSetup(&fixture, kConcurrencyModeCounter, 0);
    fixture.next->fnInitU     = shutdownInitFinish;
    fixture.prev->fnFinishD   = shutdownSourceFinish;
    line_t             *child = fixtureOpenChild(&fixture);
    muxclient_tstate_t *ts    = tunnelGetState(fixture.mux);
    twfRequire(ts->worker_states[0].owned_parents == NULL && ts->worker_states[0].selectable_parent == NULL,
               "Init failure retained parent publication");
    twfRequire(! lineIsAlive(child), "failed Init did not finish source child");
    fixtureTeardown(&fixture);
}

static void caseWorkerDrainIsLocal(uint8_t flow_control)
{
    twfSetCase("MuxClient ping tables and owner drain remain isolated between workers and instances");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kClientTestBufferSize, kMuxFrameLength * 2U);
    master_pool_t *large  = masterpoolCreateWithCapacity(8);
    master_pool_t *small  = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *splice = masterpoolCreateWithCapacity(8);
    buffer_pool_t *second_pool =
        bufferpoolCreate(large,
                         medium,
                         small,
                         4,
                         kClientTestBufferSize,
                         MEDIUM_BUFFER_SIZE_RAM_HIGH,
                         1024,
                         min((uint32_t) (kClientTestBufferSize), (uint32_t) SPLICE_PAYLOAD_LIMIT),
                         kClientTestBufferSize);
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
    twf_trace_t traces[2];
    memoryZero(traces, sizeof(traces));
    tunnel_t           *muxes[2];
    tunnel_t           *nexts[2];
    muxclient_tstate_t *states[2];
    tunnel_chain_t     *chains[2];
    for (unsigned instance = 0; instance < 2; ++instance)
    {
        muxes[instance] = tunnelCreate(
            NULL, sizeof(muxclient_tstate_t) + 2 * sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));
        nexts[instance] = twfCreateNextTunnel(&traces[instance]);
        tunnelBind(muxes[instance], nexts[instance]);
        states[instance]                                = tunnelGetState(muxes[instance]);
        states[instance]->workers_count                 = 2;
        states[instance]->flow_control                  = flow_control;
        muxclientTestBind(muxes[instance]);
        chains[instance] = twfChainCreateForWorkers((tunnel_t *[]) {muxes[instance], nexts[instance]}, 2, false, 2);
        for (wid_t wid = 0; wid < 2; ++wid)
        {
            bufferbudgetInit(&states[instance]->worker_states[wid].detached_queue_budget,
                             (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
            bufferbudgetInit(&states[instance]->worker_states[wid].pending_loss_queue_budget,
                             (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
        }
        states[instance]->concurrency_mode              = kConcurrencyModeCounter;
        states[instance]->concurrency_capacity          = UINT32_MAX;
        states[instance]->keepalive                     = true;
        states[instance]->ping_interval_ms              = 1000;
        states[instance]->pong_timeout_ms               = 90000;
        states[instance]->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
        states[instance]->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
        states[instance]->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
        if (flow_control == kMuxCredit)
        {
            states[instance]->limits.max_children                  = 16;
            states[instance]->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
            states[instance]->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
            states[instance]->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
        }
    }
    line_t         *parents[2][2];
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        for (unsigned instance = 0; instance < 2; ++instance)
            states[instance]->worker_states[wid].keepalive_table = localIdleTableCreate(loops[wid]);
        loops[wid]->cur_hrtime = 1000000;
        for (unsigned instance = 0; instance < 2; ++instance)
        {
            tunnel_t           *mux = muxes[instance];
            muxclient_tstate_t *ts  = states[instance];
            parents[instance][wid]  = twfObservedLine(mux);
            addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parents[instance][wid]), IP_PROTO_TCP);
            muxclient_lstate_t *parent = lineGetState(parents[instance][wid], mux);
            muxclientLinestateInitialize(mux, parent, parents[instance][wid], false, 0);
            muxclientRegisterParent(ts, parent);
            ts->worker_states[wid].selectable_parent = parents[instance][wid];
            parent->parent_state->selection_slot     = &ts->worker_states[wid].selectable_parent;
            tunnelNextUpstreamInit(mux, parents[instance][wid]);
            if (flow_control == kMuxCredit)
            {
                line_t *carrier = parents[instance][wid];
                wloopUpdateTime(loops[wid]);
                muxCreditStart(parent->parent_state->credit);
                twfRequire(ts->worker_states[wid].credit.timer != NULL, "missing owner-worker handshake deadline");
                const mux_credit_params_t offer = {.slots  = 1,
                                                   .floor  = kMuxCreditFloor,
                                                   .child  = kMuxMaxDataFrameLength,
                                                   .parent = kMuxMaxDataFrameLength};
                sbuf_t                   *buf   = bufferpoolGetSmallBuffer(pools[wid]);
                sbufSetLength(buf, kMuxCreditPrefaceLength);
                muxEncodeCreditPreface(sbufGetMutablePtr(buf), &offer);
                tunnelPrevDownstreamPayload(nexts[instance], carrier, buf);
                twfRequire(muxCreditReady(parent->parent_state->credit),
                           "Credit Mux handshake did not finish on the owner worker");
                // Deadline setup refreshes the loop clock. Restore the same keepalive start on both workers.
                loops[wid]->cur_hrtime        = 1000000;
                traces[instance].next_payload = 0;
            }
            tunnelPrevDownstreamEst(nexts[instance], parents[instance][wid]);
        }
        twfRequire(states[0]->worker_states[wid].keepalive_table != states[1]->worker_states[wid].keepalive_table,
                   "different MuxClient instances shared an idle table");
    }
    twfRequire(states[0]->worker_states[0].keepalive_table != states[0]->worker_states[1].keepalive_table,
               "different MuxClient workers shared an idle table");
    testWorkerBindWID(0);
    loops[0]->cur_hrtime = 2000000;
    localidletableTestRunExpiry(states[0]->worker_states[0].keepalive_table);
    twfRequire(traces[0].next_payload == 1 && traces[1].next_payload == 0 &&
                   ! ((muxclient_lstate_t *) lineGetState(parents[0][1], muxes[0]))->parent_state->awaiting_pong,
               "worker 0 expiry probed another worker or instance");
    localidletableTestRunExpiry(states[1]->worker_states[0].keepalive_table);
    twfRequireEqualU32(traces[1].next_payload, 1, "second instance did not retain its own ping schedule");
    twfBeginWorkerQuiesce(&workers[0]);
    for (unsigned instance = 0; instance < 2; ++instance)
        muxclientTunnelOnWorkerQuiesce(muxes[instance], 0, wwLifecycleProcessShutdown());
    testWorkerBindWID(1);
    twfRequire(! localidletableTestIsQuiesced(states[0]->worker_states[1].keepalive_table),
               "worker 0 quiesced another worker's keepalive table");
    loops[1]->cur_hrtime = 2000000;
    localidletableTestRunExpiry(states[0]->worker_states[1].keepalive_table);
    twfRequire(traces[0].next_payload == 2 && traces[1].next_payload == 1,
               "worker 1 lost its own schedule or probed another instance");
    localidletableTestRunExpiry(states[1]->worker_states[1].keepalive_table);
    twfRequireEqualU32(traces[1].next_payload, 2, "second instance lost its worker 1 schedule");
    twfBeginWorkerQuiesce(&workers[1]);
    for (unsigned instance = 0; instance < 2; ++instance)
        muxclientTunnelOnWorkerQuiesce(muxes[instance], 1, wwLifecycleProcessShutdown());

    testWorkerBindWID(0);
    twfDrainWorkerDispatch(&workers[0]);
    muxclientTunnelOnWorkerStop(muxes[0], 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(parents[0][0]), "worker drain retained its own parent");
    twfRequire(lineIsAlive(parents[0][1]), "worker drain closed another worker's parent");
    twfRequire(lineIsAlive(parents[1][0]), "worker drain closed another instance's parent");
    twfRequire(states[0]->worker_states[0].keepalive_table == NULL, "worker drain retained its idle table");
    if (flow_control == kMuxCredit)
        twfRequire(states[0]->worker_states[0].credit.parents == NULL &&
                       states[0]->worker_states[0].credit.timer == NULL &&
                       states[0]->worker_states[1].credit.parents != NULL &&
                       states[1]->worker_states[0].credit.parents != NULL,
                   "worker drain crossed a Credit Mux inventory boundary");
    twfRequire(states[0]->worker_states[1].owned_parents != NULL, "worker 0 drained worker 1's inventory");
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        if (wid == 1)
            twfDrainWorkerDispatch(&workers[wid]);
        for (unsigned instance = 0; instance < 2; ++instance)
        {
            muxclientTunnelOnWorkerStop(muxes[instance], wid, wwLifecycleProcessShutdown());
            twfRequire(! lineIsAlive(parents[instance][wid]) &&
                           states[instance]->worker_states[wid].keepalive_table == NULL,
                       "worker drain retained its parent or idle table");
            twfReleaseObservedLine(parents[instance][wid]);
        }
    }
    testWorkerBindWID(0);
    for (unsigned instance = 0; instance < 2; ++instance)
    {
        twfChainDestroy(chains[instance]);
        tunnelDestroy(muxes[instance]);
        tunnelDestroy(nexts[instance]);
    }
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

static bool output_close_in_est;
static bool output_release_in_est;

static void outputEstProducer(tunnel_t *prev, line_t *child_l)
{
    muxclient_lstate_t *child = lineGetState(child_l, g_client_fixture->mux);
    twfRequire(tunnelInputHeld(g_client_fixture->mux, child_l, true) ==
                   child->parent->parent_state->output.sources_throttled,
               "MuxClient did not install the current writer gate before Est");
    sbuf_t *buf       = bufferpoolGetSmallBuffer(g_client_fixture->env.pool);
    sbufSetLength(buf, 1);
    tunnelNextUpstreamPayload(prev, child_l, buf);
    if (output_release_in_est)
    {
        tunnelReleaseInput(g_client_fixture->next, child->parent->l, true);
        twfRequire(! tunnelConsumerPaused(g_client_fixture->mux, child->parent->l, true),
                   "carrier pressure did not clear during application Est");
    }
    if (output_close_in_est)
    {
        tunnelCloseFrom(prev, child_l);
        return;
    }
}

static void caseNewChildInheritsOutputGate(bool close_in_est, bool release_in_est, bool aggregate)
{
    twfSetCase(aggregate ? "MuxClient installs the high-water gate before Est"
                         : "MuxClient queues Est output below high water while the carrier is paused");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeCounter, 0);
    muxclient_tstate_t *ts           = tunnelGetState(f.mux);
    ts->concurrency_capacity         = 32;
    ts->limits.parent_write_pause_threshold  = aggregate ? 1 : kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = 0;
    line_t             *first        = fixtureOpenChild(&f);
    muxclient_lstate_t *child        = lineGetState(first, f.mux);
    line_t             *parent       = child->parent->l;
    tunnelHoldPressure(f.next, parent, true);
    sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(buf, 1);
    tunnelNextUpstreamPayload(f.prev, first, buf);
    muxTestSettle();
    twfRequire(! f.trace.next_payload && muxOutputCount(&child->parent->parent_state->output) == 1 &&
                   tunnelInputHeld(f.mux, first, true) == aggregate &&
                   tunnelConsumerPaused(f.prev, first, true) == aggregate,
               "carrier Pause failed to stop output or applied pressure at the wrong charge");
    f.prev->fnEstD      = outputEstProducer;
    output_close_in_est = close_in_est;
    output_release_in_est = release_in_est;
    line_t *second      = fixtureOpenChild(&f);
    muxTestSettle();
    if (! release_in_est)
        twfRequire(! f.trace.next_payload, "Est output escaped the paused carrier");
    if (aggregate && ! release_in_est)
        twfRequire(linePayloadParked(second, true) && lineQueuedCost(second, true).bytes == 1 &&
                       muxOutputCount(&child->parent->parent_state->output) == 1 &&
                       ! ((muxclient_lstate_t *) lineGetState(second, f.mux))->open_frame_submitted,
                   "early Est write bypassed the inherited gate");
    if (close_in_est)
        twfRequire(lineIsAlive(second) == aggregate && (! aggregate || lineHasCloseDeadline(second)),
                   "reentrant Est Finish bypassed an earlier blocked Payload");
    else
    {
        muxclient_lstate_t *second_state = lineGetState(second, f.mux);
        twfRequire(second_state->parent == child->parent &&
                       second_state->child_flow.parent_write_paused == (aggregate && ! release_in_est),
                   "new child missed parent gate");
    }
    if (! close_in_est)
        twfRequire(tunnelConsumerPaused(f.prev, second, true) == (aggregate && ! release_in_est),
                   "new producer missed parent pressure");
    tunnelReleaseInput(f.next, parent, true);
    muxTestSettle();
    twfRequire(! tunnelConsumerPaused(f.prev, first, true) &&
                   (close_in_est || ! tunnelConsumerPaused(f.prev, second, true)),
               "startup did not release all active producers");
    twfRequire(lineIsAlive(second) == ! close_in_est &&
                   f.trace.next_payload_bytes == 2 * (2 * kMuxFrameLength + 1) + (close_in_est ? kMuxFrameLength : 0),
               "startup did not preserve both opening writes and the ordered Finish");
    fixtureTeardown(&f);
}

static void caseFirstWriterTooLarge(void)
{
    twfSetCase("an oversized opening write fails its child and retires the idle exhausted parent");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, kConcurrencyModeCounter, 0);
    muxclient_tstate_t *ts                   = tunnelGetState(f.mux);
    ts->concurrency_capacity                 = 1;
    ts->limits.parent_write_limit            = 2048;
    ts->limits.parent_write_pause_threshold  = 1536;
    ts->limits.parent_write_resume_threshold = 0;
    line_t             *child                = fixtureOpenChild(&f);
    muxclient_lstate_t *parent               = ((muxclient_lstate_t *) lineGetState(child, f.mux))->parent;
    line_t             *carrier              = parent->l;
    lineRef(carrier);
    // Even a writable carrier cannot admit this backing allocation.
    sbuf_t *buf = bufferpoolGetLargeBuffer(f.env.pool);
    sbufSetLength(buf, 1);
    tunnelNextUpstreamPayload(f.prev, child, buf);
    muxTestSettle();
    twfRequire(! lineIsAlive(child) && child->aborting, "oversized first write did not abort the child");
    twfRequire(! lineIsAlive(carrier) && ! carrier->aborting && f.trace.next_finish == 1 && ! f.trace.next_payload,
               "a canceled writer stranded its carrier or emitted a spurious frame");
    lineUnref(carrier);
    fixtureTeardown(&f);
}

static void caseIdleParentWaitsForOutput(uint8_t mode, bool stop)
{
    twfSetCase("zero-child parents retain ordered final output until drain or owner Stop");
    muxclient_capacity_fixture_t f;
    fixtureSetup(&f, mode, mode == kConcurrencyModeFixedConnectionsCount ? 1 : 0);
    muxclient_tstate_t *ts           = tunnelGetState(f.mux);
    ts->concurrency_capacity         = 1;
    line_t             *child        = fixtureOpenChild(&f);
    muxclient_lstate_t *child_state  = lineGetState(child, f.mux);
    muxclient_lstate_t *parent_state = child_state->parent;
    line_t             *parent       = parent_state->l;
    lineRef(parent);
    if (mode == kConcurrencyModeTimer)
    {
        parent_state->creation_epoch = 0;
        ts->concurrency_duration     = 1;
    }
    tunnelHoldPressure(f.next, parent, true);
    sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(buf, 1);
    tunnelNextUpstreamPayload(f.prev, child, buf);
    fixtureFinishChild(&f, child);
    twfRequire(lineIsAlive(parent) && parent_state->children_count == 0 && parent_state->parent_state->owned &&
                   muxOutputCount(&parent_state->parent_state->output) == 2,
               "last-child Finish lost parent output ownership");
    twfRequire(f.trace.next_payload == 0, "final Close bypassed parent Pause");
    if (mode != kConcurrencyModeFixedConnectionsCount)
        twfRequire(ts->worker_states[0].selectable_parent == NULL && parent_state->selection_retired,
                   "pending idle parent stayed selectable");
    if (stop)
    {
        muxTestStopWorker(f.mux, &f.env.worker);
        twfRequire(! lineIsAlive(parent) && parent->aborting && ! f.trace.next_payload && ! f.trace.next_finish,
                   "Stop waited for Resume or emitted output or Finish");
    }
    else
    {
        tunnelReleaseInput(f.next, parent, true);
        muxTestSettle();
        twfRequire(f.trace.next_payload == 2, "idle parent lost final ordered output");
        twfRequire(lineIsAlive(parent) == (mode == kConcurrencyModeFixedConnectionsCount),
                   "idle drain failed to close exhausted parent or closed reusable fixed parent");
    }
    lineUnref(parent);
    fixtureTeardown(&f);
}

static void caseClientFlowControlSettings(void)
{
    twfSetCase("MuxClient selects Reactive Mux or Credit Mux and validates the associated settings");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kClientTestBufferSize, kMuxFrameLength * 2U);
    const uint32_t previous_profile = GSTATE.ram_profile;
    GSTATE.ram_profile              = kRamProfileL2Memory;
    for (size_t i = 0; i < ARRAY_SIZE(muxSelectorCases); ++i)
    {
        const mux_selector_case_t *test = &muxSelectorCases[i];
        node_t                     node = {.node_settings_json = cJSON_Parse(test->json)};
        twfRequire(node.node_settings_json != NULL, "invalid constructor test input");
        cJSON_AddStringToObject(node.node_settings_json, "mode", "counter");
        cJSON_AddNumberToObject(node.node_settings_json, "connection-capacity", 20);
        tunnel_t *mux = muxclientTunnelCreate(&node);
        twfRequire((mux != NULL) == (test->flow_control != 0), test->json);
        if (mux != NULL)
        {
            const muxclient_tstate_t *ts = tunnelGetState(mux);
            twfRequire(ts->flow_control == test->flow_control, test->json);
            twfRequire(ts->selector_source == test->source, test->json);
            twfRequire(ts->adaptive_window == test->adaptive, test->json);
            mux->onPrepare(mux);
            muxclientTunnelDestroy(mux, wwLifecycleStartupRollback());
        }
        cJSON_Delete(node.node_settings_json);
    }
    GSTATE.ram_profile = previous_profile;
    twfWorkerEnvTeardown(&env);
}

#include "muxclient_health_cases.h"

/* Credit cases also use the health fixture's clock and ping helpers. */
#include "muxclient_credit_cases.h"

static void caseParentMemoryBudget(bool fixed)
{
    twfSetCase(fixed ? "MuxClient reuses an admitted Credit Mux parent when the second fixed slot cannot fit"
                     : "MuxClient keeps a retired counter parent charged until its final output drains");
    muxclient_capacity_fixture_t f = {0};
    twfWorkerEnvSetup(&f.env, kClientTestBufferSize, kMuxFrameLength * 2U);
    const uint32_t previous_profile = GSTATE.ram_profile;
    GSTATE.ram_profile              = kRamProfileS1Memory;
    // Exactly one S1 parent fits (8 MiB receive plus 4 MiB write).
    node_t node = {.type = (char *) "MuxClient", .required_padding_left = 2 * kMuxFrameLength};
    node.node_settings_json =
        cJSON_Parse(fixed ? "{\"mode\":\"fixed-connections-count\",\"per-worker-connections-count\":2,"
                            "\"flow-control\":\"credit\",\"memory-budget\":12582912}"
                          : "{\"mode\":\"counter\",\"connection-capacity\":2,\"memory-budget\":12582912}");
    twfRequire(node.node_settings_json != NULL, "invalid budget fixture settings");
    f.mux = muxclientTunnelCreate(&node);
    fixtureBind(&f);
    f.mux->onPrepare(f.mux);
    f.prev->fnFinishD = shutdownSourceFinish;

    line_t *first = fixtureOpenChild(&f);
    twfRequire(lineIsAlive(first) && f.trace.next_init == 1 && f.trace.prev_est == 1,
               "one-parent budget failed on first selection");
    muxclient_lstate_t *child   = lineGetState(first, f.mux);
    muxclient_lstate_t *parent  = child->parent;
    line_t             *carrier = parent->l;
    lineRef(carrier);
    if (fixed)
        creditClientReply(&f, carrier, 2);
    line_t *second = fixtureOpenChild(&f);
    twfRequire(lineIsAlive(second) && ((muxclient_lstate_t *) lineGetState(second, f.mux))->parent == parent,
               "budget prevented reuse of the admitted parent");
    line_t *rejected = fixtureOpenChild(&f);
    twfRequire(! lineIsAlive(rejected) && f.trace.next_init == 1 && f.trace.prev_finish == 1 && f.trace.prev_est == 2,
               "budget refusal opened another parent or failed to finish only the new child");
    twfRequire(lineIsAlive(first) && lineIsAlive(second) && lineIsAlive(carrier) && parent->children_count == 2 &&
                   parent->selection_retired == ! fixed,
               "budget refusal disturbed existing children or changed parent eligibility");

    const mux_cid_t cid = child->connection_id;
    fixtureFinishChild(&f, first);
    if (fixed)
    {
        /* An empty Credit session owes Open before the peer can close. */
        muxTestSettle();
        twfRequire(f.trace.next_payload_bytes == kMuxCreditPrefaceLength + 2 * kMuxFrameLength,
                   "empty session did not send exactly Open and Close");
        sendParentFrame(&f, carrier, cid, kMuxFlagClose, 0);
        twfRequire(lineIsAlive(carrier), "fixed carrier closed before Done");
        sendParentFrame(&f, carrier, cid, kMuxFlagDone, 0);
    }
    else
    {
        tunnelHoldPressure(f.next, carrier, true);
        fixtureFinishChild(&f, second);
        line_t *early = fixtureOpenChild(&f);
        twfRequire(lineIsAlive(carrier) && ! lineIsAlive(early) && f.trace.next_init == 1,
                   "pending final output released the parent reservation early");
        tunnelReleaseInput(f.next, carrier, true);
        muxTestSettle();
        twfRequire(! lineIsAlive(carrier), "retired parent survived final output drain");
        twfRequireLineStateZeroed(carrier, f.mux, "retired parent retained local state");
    }
    line_t *replacement = fixtureOpenChild(&f);
    twfRequire(lineIsAlive(replacement) && f.trace.next_init == (fixed ? 1U : 2U),
               "released capacity did not admit the next child on the expected carrier");
    lineUnref(carrier);
    fixtureTeardown(&f);
    cJSON_Delete(node.node_settings_json);
    GSTATE.ram_profile = previous_profile;
}

int main(void)
{
    caseEmbeddedWorkerStates();
    caseParentMemoryBudget(true);
    caseParentMemoryBudget(false);
    caseClientFlowControlSettings();
    caseCreditPendingSelection(kConcurrencyModeCounter, false);
    caseCreditPendingSelection(kConcurrencyModeTimer, false);
    caseCreditPendingSelection(kConcurrencyModeFixedConnectionsCount, false);
    caseCreditPendingSelection(kConcurrencyModeFixedConnectionsCount, true);
    caseCreditSmallerPeer();
    caseCreditEarlyPause();
    caseTimerRotationIgnoresWallClock();
    caseIdleParentParserRetirement();
    caseKeepaliveTableAdmission(false);
    caseKeepaliveTableAdmission(true);
    caseKeepaliveLoopAdmission(kMuxIdleTimerStopBeforeAdmission);
    caseKeepaliveLoopAdmission(kMuxIdleTimerStopAfterAdmission);
    caseKeepaliveLoopAdmission(kMuxIdleTimerNoStop);
    caseSeparatePingAndReplyItems();
    caseCappedTimeoutRetriesWithoutSelection(false);
    caseCappedTimeoutRetriesWithoutSelection(true);
    caseReplyDeadlinePrecedesNextPing();
    caseParentFirstProbeWaitsForInterval();
    caseParentProbeDiscoveryAndPause();
    caseParentProbeSnapshotReentrancy();
    caseParentProbeOtherModes(kConcurrencyModeCounter);
    caseParentProbeOtherModes(kConcurrencyModeTimer);
    caseIdleParentTimeoutWhilePaused();
    caseParentHealthClockAndSelection();
    caseParentSoftReplacement(false);
    caseParentSoftReplacement(true);
    caseIdleStalledParent(0);
    caseIdleStalledParent(1);
    caseIdleStalledParent(2);
    caseIdleStalledParent(3);
    caseParentHealthDisabled();
    caseParentHealthReentrantReply();
    caseSpliceBatchHealth();
    caseNewChildInheritsOutputGate(false, false, true);
    caseNewChildInheritsOutputGate(false, false, false);
    caseNewChildInheritsOutputGate(false, true, true);
    caseNewChildInheritsOutputGate(false, true, false);
    caseNewChildInheritsOutputGate(true, false, true);
    caseNewChildInheritsOutputGate(true, false, false);
    caseFirstWriterTooLarge();
    caseIdleParentWaitsForOutput(kConcurrencyModeCounter, false);
    caseIdleParentWaitsForOutput(kConcurrencyModeTimer, false);
    caseIdleParentWaitsForOutput(kConcurrencyModeFixedConnectionsCount, false);
    caseIdleParentWaitsForOutput(kConcurrencyModeCounter, true);
    caseIdleParentWaitsForOutput(kConcurrencyModeTimer, true);
    caseIdleParentWaitsForOutput(kConcurrencyModeFixedConnectionsCount, true);
    caseWorkerDrainIsLocal(kMuxReactive);
    caseWorkerDrainIsLocal(kMuxCredit);
    caseShutdownInventory(kConcurrencyModeCounter, 0, 1);
    caseShutdownInventory(kConcurrencyModeCounter, 0, 2);
    caseShutdownInventory(kConcurrencyModeTimer, 1, false);
    caseShutdownInventory(kConcurrencyModeFixedConnectionsCount, 2, false);
    caseInitClosesInventoriedParent();
    caseCounterParentRetiresOnlyOnNextSelection();
    caseTimerParentRetiresOnlyOnNextSelection();
    caseHardCapIndependentOfMode(kConcurrencyModeCounter,
                                 "MuxClient counter mode enforces max_children independently of exhaustion");
    caseHardCapIndependentOfMode(kConcurrencyModeTimer,
                                 "MuxClient timer mode enforces max_children independently of duration");
    caseFixedParentsBalanceRejectAndReuse();
    caseServerCloseTargetsOnlyIndexedChild();
    caseProductionHashDispatchAtScale();

    printf("muxclient_capacity_dispatch_test: all cases passed\n");
    return 0;
}
