/*
 * Covers: owned line finish muxserver; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseInternalOwnerFinishKillsChildOnly, caseParentFinishKillsOwnedChildren,
 * caseParentOverflowFailsArrival, caseOrderedDrain, caseEmptyPausedService,
 * caseDetachedQuota, caseDetachedRemovalOrder and caseWorkerStopBeforeDelivery.
 * CTest: waterwall.owned_line_finish_muxserver_unit
 */
/* The ingress owns the carrier. MuxServer owns each service. Keep
 * observers while checking logical retirement and the last pool release. */
#include "MuxServer/structure.h"
#include "net/tunnel_flow_advanced.h"

#include "test_assert.h"

#define requireEqualCharge(actual, expected, message)                                                                  \
    TEST_EQUAL_SIZE(TEST_FAILURE_QUICK_EXIT, actual, expected, message)

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "mux_receive_fixture.h"
#include "muxserver_fixture.h"

enum
{
    kTestLargeBufferSize = 64u * 1024u,
    kTestChildCid        = 7
};

typedef struct muxserver_fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *mux;
    tunnel_t        *next;
    line_t          *parent_l;
    line_t          *child_l;
} muxserver_fixture_t;

static void requireLiveChildResources(muxserver_fixture_t *fixture, uint32_t expected, const char *message)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count), expected, message);
    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    twfRequireEqualU32(table == NULL ? 0 : (uint32_t) localidletableGetItemCount(table), expected, message);
}

static void requireOpenEndpoint(tunnel_t *t, line_t *l)
{
    twfRequire(lineCanStartWork(l, t), "fixture endpoint was not attached");
}

static line_t *createServerParent(muxserver_fixture_t *fixture)
{
    line_t *parent = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parent), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, parent);
    return parent;
}

static void fixtureSetup(muxserver_fixture_t *fixture)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    // The Close frame this close path writes is prepended into the buffer's left
    // padding, exactly as the chain's summed required_padding_left would allow.
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, kMuxFrameLength * 2);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    twfRequire(fixture->mux != NULL, "failed to create the MuxServer tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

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
    ts->max_live_children                 = 1024;
    ts->memory_fallback_max_live_children = 1024;
    ts->initial_child_idle_timeout_ms     = 60000;
    ts->active_child_idle_timeout_ms      = 60000;
    ts->workers_count                     = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});

    muxserverTestBind(fixture->mux);
    fixture->next->fnInitU = requireOpenEndpoint;
    fixture->prev->fnEstD  = requireOpenEndpoint;
    fixture->chain         = twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->mux, fixture->next}, 3, false);
    fixture->parent_l      = createServerParent(fixture);
    fixture->child_l       = lineCreateForTunnel(fixture->mux, 0);

    muxserver_lstate_t *parent_ls = lineGetState(fixture->parent_l, fixture->mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture->child_l, fixture->mux);

    twfRequire(muxserverTryReserveLiveChildSlot(ts, ts->max_live_children),
               "failed to reserve the fixture child's aggregate slot");
    muxserverLinestateInitialize(fixture->mux, child_ls, fixture->child_l, true, kTestChildCid);
    child_ls->child_slot_reserved = true;
    twfRequire(muxserverEnsureChildIdleTable(fixture->mux, child_ls->l),
               "failed to create the fixture child idle table");
    twfRequire(muxserverArmChildIdle(fixture->mux, child_ls), "failed to register child idle timeout");
    twfRequire(muxJoinConnection(parent_ls, child_ls), "failed to attach the child receive direction");
    tunnelNextUpstreamInit(fixture->mux, fixture->child_l);
    muxWatchChild(child_ls);
    requireLiveChildResources(fixture, 1, "fixture child was not both reserved and armed");
}

/**
 * Close whatever the case left alive. The parent is borrowed, so this stands in
 * for the adapter that really owns it.
 */
static void fixtureTeardown(muxserver_fixture_t *fixture)
{
    if (fixture->parent_l != NULL)
    {
        if (lineCanStartWork(fixture->parent_l, fixture->prev))
            tunnelCloseFrom(fixture->prev, fixture->parent_l);
        twfReleaseObservedLine(fixture->parent_l);
    }
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 0, "fixture teardown retained an aggregate child slot");
    requireLiveChildResources(fixture, 0, "fixture teardown retained an idle child");
    muxserverTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    tunnelDestroy(fixture->mux);
    tunnelDestroy(fixture->prev);
    twfWorkerEnvTeardown(&fixture->env);
}

// ---------------------------------------------------------------------------
// The owned child dies; the borrowed parent does not
// ---------------------------------------------------------------------------

static void caseInternalOwnerFinishKillsChildOnly(void)
{
    twfSetCase("muxserver downstream Finish closes the owned child line");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture);

    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent_l, fixture.mux);
    twfRequireEqualU32(parent_ls->children_count, 1, "the fixture must start with one attached child");

    // The child's next side finished us, so this is the owner reacting to a real
    // downstream Finish.
    lineRef(fixture.child_l);
    tunnelCloseFrom(fixture.next, fixture.child_l);
    twfRequire(! lineIsAlive(fixture.child_l), "downstream Finish left the owned child alive");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "service retained state after Finish");

    // Nothing may be reflected toward the side that finished us.
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a received downstream Finish must not be reflected upstream");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a received downstream Finish must not answer upstream");

    // The peer still learns about the close, over the borrowed parent line.
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "the mux Close frame must be written to the parent line");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "closing one child must not finish the parent connection");

    // The borrowed parent is untouched: still alive, still holding its own state,
    // and no longer counting the child.
    twfRequire(lineIsAlive(fixture.parent_l), "the borrowed parent line must survive an owned child's close");
    twfRequire(parent_ls->l == fixture.parent_l, "the borrowed parent's line state must survive");
    twfRequireEqualU32(parent_ls->children_count, 0, "the closed child must be unlinked from its parent");
    twfRequire(parent_ls->child_next == NULL, "the closed child must be unlinked from the sibling list");

    twfRequireOwnedLineReclaimed(fixture.child_l, "muxserverTunnelDownstreamFinish");
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// A parent teardown closes its owned children the same way
// ---------------------------------------------------------------------------

static void caseParentFinishKillsOwnedChildren(void)
{
    twfSetCase("muxserver parent Finish closes every owned child line");

    muxserver_fixture_t fixture;
    fixtureSetup(&fixture);

    // Hold the child the way a suspended frame would, then finish the parent from
    // its prev side. Both retire independently through their own creator.
    lineRef(fixture.child_l);
    tunnelCloseFrom(fixture.prev, fixture.parent_l);

    twfRequire(! lineIsAlive(fixture.child_l),
               "muxserverTunnelUpstreamFinish returned with an owned child line still alive");
    twfRequireLineStateZeroed(fixture.child_l, fixture.mux, "the closed child's line state must be destroyed");

    // The parent's prev finished us, so the child's still-open next side is the
    // only direction that may be told.
    twfRequireEqualU32(fixture.trace.next_finish, 1, "the owned child's next side must be finished exactly once");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "a received upstream Finish must not be reflected downstream");

    twfRequire(! lineIsAlive(fixture.parent_l), "the carrier survived its owner and borrower");
    twfRequireLineStateZeroed(fixture.parent_l, fixture.mux, "the parent's own line state must still be destroyed");

    twfRequireOwnedLineReclaimed(fixture.child_l, "muxserverTunnelUpstreamFinish");

    fixtureTeardown(&fixture);
}

static line_t *createServerChild(muxserver_fixture_t *fixture, muxserver_lstate_t *parent_ls, mux_cid_t cid)
{
    line_t             *child_l  = lineCreateForTunnel(fixture->mux, 0);
    muxserver_lstate_t *child_ls = lineGetState(child_l, fixture->mux);
    muxserver_tstate_t *ts       = tunnelGetState(fixture->mux);

    twfRequire(muxserverTryReserveLiveChildSlot(ts, ts->max_live_children),
               "failed to reserve an additional server child slot");
    muxserverLinestateInitialize(fixture->mux, child_ls, child_l, true, cid);
    child_ls->child_slot_reserved = true;
    twfRequire(muxserverEnsureChildIdleTable(fixture->mux, child_ls->l),
               "failed to ensure the fixture child idle table");
    twfRequire(muxserverArmChildIdle(fixture->mux, child_ls), "failed to register child idle timeout");
    twfRequire(muxJoinConnection(parent_ls, child_ls), "failed to attach the child receive direction");
    tunnelNextUpstreamInit(fixture->mux, child_l);
    muxWatchChild(child_ls);
    return child_l;
}

static mux_reactive_worker_t *workerState(muxserver_fixture_t *f)
{
    muxserver_tstate_t *ts = tunnelGetState(f->mux);
    return &ts->worker_states[0].reactive;
}

static void queueService(muxserver_fixture_t *f, line_t *line, size_t length)
{
    twfRequire(queueDecoded(lineGetState(line, f->mux), decodedInput(f->env.pool, (uint32_t) length)),
               "service could not retain a decoded record");
}

static void caseParentOverflowFailsArrival(void)
{
    twfSetCase("MuxServer preserves the larger older service at aggregate overflow");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    muxserver_tstate_t *ts     = tunnelGetState(f.mux);
    muxserver_lstate_t *parent = lineGetState(f.parent_l, f.mux);
    line_t             *older  = createServerChild(&f, parent, 8);
    for (mux_cid_t cid = 9; cid < 12; ++cid)
        discard createServerChild(&f, parent, cid);
    lineRef(f.child_l);
    exerciseSkewedArrival(f.mux, f.parent_l, older, f.child_l, &ts->limits, &f.trace);
    requireLiveChildResources(&f, 4, "overflow disturbed surviving service slots or timers");
    twfRequireOwnedLineReclaimed(f.child_l, "overflow arrival");
    fixtureTeardown(&f);
}

static void caseParentBufferLimitCanBeDisabled(void)
{
    twfSetCase("MuxServer unlimited parent still accounts for every retained record");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    muxserver_tstate_t *ts     = tunnelGetState(f.mux);
    muxserver_lstate_t *parent = lineGetState(f.parent_l, f.mux);
    setReceiveLimits(parent, &ts->limits, ts->limits.child_buffer_limit, 0);
    queueService(&f, f.child_l, 32768);
    twfRequire(muxChildQueueUsage(parent->parent_state).charge == decodedCost(f.env.pool, 32768) &&
                   lineQueuedCost(f.child_l, true).bytes == 32768 && f.trace.prev_payload == 1 && f.trace.len == 1,
               "unlimited parent lost a delivery charge or emitted an unexpected callback");
    tunnelReleaseUpstreamInput(f.next, f.child_l);
    fixtureTeardown(&f);
}

typedef enum
{
    kOrdered,
    kCloseDuringPayload,
    kLocalLoss,
    kStop,
    kReblock
} drain_case_t;

static drain_case_t scenario;
static uint32_t     first_size, second_size;
static input_result_t servicePayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t        *buf    = inputTake(input);
    const bool     first  = twfTrace(next)->next_payload == 0;
    const uint32_t length = first ? first_size : second_size;
    twfRequire(sbufGetLength(buf) == length && sbufGetRawPtr(buf)[0] == (uint8_t) length &&
                   lineQueuedPayloadCount(line, true) == (size_t) first,
               "service delivery reordered a retained record or released the wrong count");
    twfRecordNextPayload(next, line, buf);
    if (first && scenario == kCloseDuringPayload)
        tunnelCloseFrom(next, line);
    else if (first && scenario == kReblock)
        tunnelHoldUpstreamInput(next, line);
    return kInputReady;
}

static void caseOrderedDrain(bool parent_loss, drain_case_t mode, uint32_t first, uint32_t second)
{
    twfSetCase(parent_loss ? "MuxServer detached service drains independently of its lost carrier"
                           : "MuxServer peer Close retires routing before ordered delivery completes");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    line_t *service = f.child_l;
    lineRef(service);
    scenario                      = mode;
    first_size                    = first;
    second_size                   = second;
    f.next->fnPayloadU            = servicePayload;
    mux_reactive_worker_t *worker = workerState(&f);
    queueService(&f, service, first);
    queueService(&f, service, second);
    twfRequire(f.trace.prev_payload == 1 && f.trace.len == 1, "the blocked service did not send one Pause");
    memoryZero(&f.trace, sizeof(f.trace));
    const size_t charge = decodedCost(f.env.pool, first) + decodedCost(f.env.pool, second);
    twfRequire(lineQueuedCost(service, true).charge == charge, "wrong initial service charge");
    if (parent_loss)
        tunnelCloseFrom(f.prev, f.parent_l);
    else
        tunnelNextUpstreamPayload(
            f.prev, f.parent_l, muxControlFrame(f.mux, f.parent_l, kTestChildCid, kMuxFlagClose, false));
    muxTestSettle();
    twfRequire(! lineTunnelIsAttached(service, f.mux) && lineIsAlive(service) && service->close_deadline_ms &&
                   service->backlog_count == 3 && lineQueuedCost(service, true).charge == charge && ! f.trace.len,
               "CID retirement did not preserve both payloads and the following Finish");
    twfRequire(worker->detached_count == (size_t) parent_loss && worker->blocked_count == (size_t) parent_loss &&
                   bufferbudgetGetUsage(&worker->detached).charge == (parent_loss ? charge : 0),
               "detachment charged the wrong owner or lost a blocked service");
    requireLiveChildResources(&f, 1, "CID retirement prematurely released the service slot or timer");
    tunnelResumeInput(f.next, service, true);
    twfRequire(linePayloadParked(service, true) && ! f.trace.len, "late Resume released a hard gate");
    if (mode == kStop)
        muxserverTunnelOnWorkerStop(f.mux, 0, wwLifecycleProcessShutdown());
    else if (mode == kLocalLoss)
        tunnelFailLine(f.next, service);
    else
    {
        const uint64_t deadline = service->close_deadline_ms;
        tunnelReleaseUpstreamInput(f.next, service);
        if (mode == kReblock)
        {
            twfRequire(lineIsAlive(service) && service->close_deadline_ms == deadline &&
                           lineQueuedCost(service, true).bytes == second && worker->blocked_count == 1 &&
                           worker->blocked_charge == decodedCost(f.env.pool, second) && service->backlog_count == 2 &&
                           f.trace.next_payload == 1 && ! f.trace.next_finish,
                       "a reblock lost its remaining suffix, quota or deadline");
            tunnelReleaseUpstreamInput(f.next, service);
        }
    }
    muxTestSettle();
    const bool complete = mode == kOrdered || mode == kReblock;
    twfRequire(! lineIsAlive(service) && f.trace.next_payload == (complete ? 2U : mode == kCloseDuringPayload) &&
                   f.trace.next_finish == (uint32_t) complete && ! f.trace.prev_payload && ! f.trace.prev_finish,
               "service settlement repeated or reflected a terminal callback");
    twfRequire(! worker->bindings && ! worker->detached_count && ! worker->blocked_count && ! worker->blocked_charge,
               "drain left a receive binding or blocked quota behind");
    requireLiveChildResources(&f, 0, "drain retained a service timer or reservation");
    twfRequireOwnedLineReclaimed(service, "ordered service drain");
    fixtureTeardown(&f);
}

static void caseEmptyPausedService(void)
{
    twfSetCase("MuxServer Pause alone never keeps an empty detached service alive");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    lineRef(f.child_l);
    tunnelHoldPressure(f.next, f.child_l, true);
    twfRequire(f.trace.prev_payload == 1, "service Pause did not reach the wire");
    tunnelCloseFrom(f.prev, f.parent_l);
    twfRequire(! lineIsAlive(f.child_l) && f.trace.next_finish == 1 && ! workerState(&f)->bindings &&
                   ! workerState(&f)->blocked_count && ! f.trace.next_payload,
               "an empty service waited for Resume after carrier loss");
    twfRequireOwnedLineReclaimed(f.child_l, "empty detached child");
    fixtureTeardown(&f);
}

static void caseDetachedQuota(bool count, bool unlimited)
{
    twfSetCase("MuxServer applies the strict detached quota only to newly blocked services");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    muxserver_tstate_t    *ts        = tunnelGetState(f.mux);
    mux_reactive_worker_t *worker    = workerState(&f);
    const size_t           cost      = decodedCost(f.env.pool, 23);
    ts->limits.detached_buffer_limit = (! count && ! unlimited) ? (uint32_t) (2 * cost) : 0;
    ts->limits.detached_child_limit  = count ? 2 : 0;
    line_t *older                    = f.child_l;
    lineRef(older);
    queueService(&f, older, 23);
    tunnelCloseFrom(f.prev, f.parent_l);
    twfReleaseObservedLine(f.parent_l);
    f.parent_l    = createServerParent(&f);
    line_t *later = createServerChild(&f, lineGetState(f.parent_l, f.mux), 8);
    lineRef(later);
    queueService(&f, later, 31);
    tunnelCloseFrom(f.prev, f.parent_l);
    size_t kept = unlimited ? 2 : 1;
    twfRequire(lineIsAlive(older) && lineIsAlive(later) == unlimited && later->aborting == ! unlimited &&
                   worker->blocked_count == kept && worker->detached_count == kept &&
                   worker->blocked_charge == kept * cost,
               "a detached quota either evicted the older service or undercounted a new block");
    tunnelReleaseUpstreamInput(f.next, older);
    if (unlimited)
        tunnelReleaseUpstreamInput(f.next, later);
    twfRequire(f.trace.next_finish == kept && f.trace.next_payload_bytes == (unlimited ? 54U : 23U),
               "remaining service did not drain from the detached budget");
    twfRequireOwnedLineReclaimed(older, "older detached child");
    twfRequireOwnedLineReclaimed(later, "new detached child");
    fixtureTeardown(&f);
}
static void caseDetachedRemovalOrder(void)
{
    twfSetCase("MuxServer releases an independent head, middle and tail binding after carrier loss");
    static const uint32_t lengths[] = {5, 7, 11, 13};
    static const unsigned order[]   = {3, 1, 0, 2};
    muxserver_fixture_t   f;
    fixtureSetup(&f);
    mux_reactive_worker_t *worker = workerState(&f);
    muxserver_lstate_t    *parent = lineGetState(f.parent_l, f.mux);
    line_t                *lines[ARRAY_SIZE(lengths)];
    size_t                 total = 0;
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        lines[i] = i ? createServerChild(&f, parent, kTestChildCid + i) : f.child_l;
        lineRef(lines[i]);
        queueService(&f, lines[i], lengths[i]);
        total += decodedCost(f.env.pool, lengths[i]);
    }
    tunnelCloseFrom(f.prev, f.parent_l);
    twfRequire(bufferbudgetGetUsage(&worker->detached).charge == total && worker->blocked_count == ARRAY_SIZE(lines),
               "parent loss did not detach all blocked directions");
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        line_t *line = lines[order[i]];
        total -= lineQueuedCost(line, true).charge;
        if (i == 1)
            tunnelFailLine(f.next, line);
        else if (i == 2)
            tunnelCloseFrom(f.next, line);
        else
            tunnelReleaseUpstreamInput(f.next, line);
        muxTestSettle();
        twfRequireOwnedLineReclaimed(line, "retired detached service");
        twfRequire(worker->blocked_charge == total && bufferbudgetGetUsage(&worker->detached).charge == total &&
                       worker->bindings == ARRAY_SIZE(lines) - i - 1 && worker->detached_count == worker->bindings &&
                       worker->blocked_count == worker->bindings,
                   "out-of-order retirement corrupted the remaining detached totals");
    }
    twfRequire(f.trace.next_payload == 2 && f.trace.next_finish == 2 && f.trace.next_payload_bytes == 24,
               "canceled input and writable services settled in the wrong order");
    fixtureTeardown(&f);
}

static void caseWorkerStopBeforeDelivery(bool timer_refused)
{
    twfSetCase("MuxServer worker stop settles pending sibling work without relying on timer admission");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    line_t *sibling = createServerChild(&f, lineGetState(f.parent_l, f.mux), 8);
    lineRef(f.child_l);
    lineRef(sibling);
    queueService(&f, f.child_l, 7);
    queueService(&f, f.child_l, 31);
    if (timer_refused)
    {
        discard wloopRequestQuiesce(f.env.loop);
        wloopBeginQuiesce(f.env.loop);
    }
    wloopEnterOperation();
    tunnelCloseFrom(f.prev, f.parent_l);
    muxserverTunnelOnWorkerQuiesce(f.mux, 0, wwLifecycleProcessShutdown());
    wloopLeaveOperation(f.env.loop);
    tunnelDispatchQuiesce(&f.env.worker);
    tunnelDispatchDrain(&f.env.worker);
    muxserverTunnelOnWorkerStop(f.mux, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(f.parent_l) && ! lineIsAlive(f.child_l) && ! lineIsAlive(sibling) &&
                   ! f.trace.next_payload && ! f.trace.prev_finish && ! workerState(&f)->bindings,
               "shutdown left pending services or delivered blocked input");
    twfRequireOwnedLineReclaimed(f.child_l, "worker stop blocked sibling");
    twfRequireOwnedLineReclaimed(sibling, "worker stop writable sibling");
    fixtureTeardown(&f);
}

/* A tunnel before MuxServer may already own the outgoing direction
 * or have submitted an earlier response on the borrowed carrier. */
static void caseBorrowedCarrierBudget(bool conflict)
{
    twfSetCase("MuxServer respects an existing carrier budget and inherits earlier output charge");
    muxserver_fixture_t f;
    fixtureSetup(&f);
    muxserver_tstate_t *ts      = tunnelGetState(f.mux);
    line_t             *carrier = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(carrier), IP_PROTO_TCP);
    buffer_budget_t other;
    bufferbudgetInit(&other, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    if (conflict)
        twfRequire(lineTryRebindBudget(f.prev, carrier, false, &other, SIZE_MAX), "could not seed prior owner");
    tunnelHoldDownstreamInput(f.prev, carrier);
    sbuf_t      *prefix                      = decodedInput(f.env.pool, 1);
    const size_t charge                      = sbufGetQueueCharge(prefix) + tunnelQueuedEventSize();
    ts->limits.parent_write_pause_threshold  = (uint32_t) charge;
    ts->limits.parent_write_resume_threshold = 0;
    tunnelDownstreamPayload(f.prev, carrier, prefix);
    tunnelNextUpstreamInit(f.prev, carrier);
    muxTestSettle();
    if (conflict)
    {
        twfRequire(! lineIsAlive(carrier) && carrier->aborting && ! f.trace.prev_payload,
                   "MuxServer replaced another carrier owner or delivered its output");
        twfRequireLineStateZeroed(carrier, f.mux, "failed carrier binding retained MuxServer state");
    }
    else
    {
        mux_line_t          *parent = lineGetState(carrier, f.mux);
        mux_parent_output_t *output = &parent->parent_state->output;
        twfRequire(muxOutputCharge(output) == charge && output->sources_throttled &&
                       carrier->directions[false].owner == f.mux && ! carrier->directions[true].owner,
                   "existing output did not transfer to the high-water carrier binding");
        tunnelReleaseDownstreamInput(f.prev, carrier);
        muxTestSettle();
        twfRequire(! muxOutputCharge(output) && ! output->sources_throttled && f.trace.prev_payload == 1,
                   "the preexisting output failed to release its carrier charge");
        tunnelCloseFrom(f.prev, carrier);
    }
    bufferbudgetAssertEmpty(&other);
    twfReleaseObservedLine(carrier);
    fixtureTeardown(&f);
}

int main(void)
{
    caseBorrowedCarrierBudget(true);
    caseBorrowedCarrierBudget(false);
    caseInternalOwnerFinishKillsChildOnly();
    caseParentFinishKillsOwnedChildren();
    caseParentOverflowFailsArrival();
    caseParentBufferLimitCanBeDisabled();
    caseOrderedDrain(false, kOrdered, 13, 17);
    caseOrderedDrain(false, kCloseDuringPayload, 13, 17);
    caseOrderedDrain(true, kOrdered, 19, 23);
    caseOrderedDrain(true, kLocalLoss, 11, 29);
    caseOrderedDrain(true, kStop, 7, 31);
    caseOrderedDrain(true, kReblock, 17, 37);
    caseEmptyPausedService();
    caseDetachedQuota(false, false);
    caseDetachedQuota(false, true);
    caseDetachedQuota(true, false);
    caseDetachedRemovalOrder();
    caseWorkerStopBeforeDelivery(false);
    caseWorkerStopBeforeDelivery(true);
    printf("owned_line_finish_muxserver_test: all cases passed\n");
    return 0;
}
