/*
 * Covers: muxserver admission reentrancy; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseExactPerParentCapPreservesSiblings, caseAggregateCapAcrossParentsReusesOneReleasedSlot,
 * caseMemoryAdmissionDrivesProductionParser, caseReserveBoundaryAndTwoConditionRecovery,
 * caseInitialProviderStatusUsesImmediateFallback, caseLastValidFreshnessThenFallback,
 * caseFreshAbundantUsesButNeverBypassesHardCeiling, caseRejectionCanDestroyParentReentrantly; the driver
 * lists the remaining cases
 * CTest: waterwall.muxserver_admission_reentrancy_unit
 */
#include "MuxServer/structure.h"
#include "net/tunnel_flow_advanced.h"

#include "MuxCommon/credit/wire.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/payload_gate.h"
#include "loggers/network_logger.h"
#include "mux_deadline_clock.h"
#include "mux_selector_cases.h"
#include "muxserver_fixture.h"

enum
{
    kServerTestBufferSize = 64 * 1024,
    kServerTestMaxParents = 4,
};

typedef struct server_memory_provider_s
{
    atomic_ullong                   now_ms;
    uint64_t                        host_total;
    uint64_t                        host_available;
    uint64_t                        cgroup_limit;
    uint64_t                        cgroup_current;
    system_memory_provider_result_t result;
    bool                            cgroup_limited;
} server_memory_provider_t;

typedef struct muxserver_admission_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    twf_payload_gate_t gate;
    tunnel_chain_t  *chain;
    tunnel_t        *prev;
    tunnel_t        *mux;
    tunnel_t        *next;
    line_t          *parents[kServerTestMaxParents];
    line_t          *service;
    unsigned         init_feedback;
    unsigned         close_case;
    unsigned         aborts;
    uint32_t         parent_count;
    uint8_t         *capture;
} muxserver_admission_fixture_t;

static muxserver_admission_fixture_t *g_server_fixture = NULL;
static size_t                         pending_closes;

static void captureParentStats(int level, const char *message, int length)
{
    if (level != LOG_LEVEL_INFO || length <= 0)
        return;
    // Logger handlers receive a byte span. Both fields are in the prefix.
    char         prefix[512];
    const size_t count = MIN_SIZE((size_t) length, sizeof(prefix) - 1);
    memoryCopy(prefix, message, count);
    prefix[count] = '\0';
    if (! strstr(prefix, "MuxServer: main line stats"))
        return;
    const char *field = strstr(prefix, "children-close-pending=");
    twfRequire(field && sscanf(field, "children-close-pending=%zu", &pending_closes) == 1,
               "main line stats omitted pending child closes");
}

static void requirePendingCloses(mux_line_t *parent, size_t expected)
{
    const muxserver_tstate_t *ts = tunnelGetState(parent->t);
    pending_closes               = SIZE_MAX;
    muxLogParentStats(parent, ts->flow_control, ts->selector_source, ts->adaptive_window);
    twfRequire(pending_closes == expected, "main line stats miscounted pending child closes");
}

static uint64_t serverMemoryNow(void *userdata)
{
    server_memory_provider_t *provider = userdata;
    return atomicLoadU64Relaxed(&provider->now_ms);
}

static system_memory_provider_result_t serverMemoryProvider(void *userdata, system_memory_snapshot_t *snapshot)
{
    server_memory_provider_t *provider = userdata;
    if (provider->result != kSystemMemoryProviderOk)
    {
        return provider->result;
    }

    snapshot->host_total_bytes     = provider->host_total;
    snapshot->host_available_bytes = provider->host_available;
    snapshot->cgroup_limit_bytes   = provider->cgroup_limit;
    snapshot->cgroup_current_bytes = provider->cgroup_current;
    snapshot->effective_total_bytes = min(provider->host_total, provider->cgroup_limit);
    snapshot->cgroup_available_bytes =
        provider->cgroup_current >= provider->cgroup_limit ? 0 : provider->cgroup_limit - provider->cgroup_current;
    snapshot->cgroup_limited = provider->cgroup_limited;
    return kSystemMemoryProviderOk;
}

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

/* The service and the carrier owner are separate participants. A fault
 * in service Init can only notify the owner on its own line. */
static void loseParent(tunnel_t *prev, line_t *line)
{
    tunnelCloseFrom(prev, line);
}

static void requestParentLoss(muxserver_admission_fixture_t *fixture)
{
    fixture->prev->fnEstD = loseParent;
    tunnelDownstreamEst(fixture->prev, fixture->parents[0]);
}

static line_t *fixtureCreateParent(muxserver_admission_fixture_t *fixture)
{
    twfRequire(fixture->parent_count < kServerTestMaxParents, "too many MuxServer parents in one fixture");
    line_t *parent_l                          = twfObservedLine(fixture->prev);
    fixture->parents[fixture->parent_count++] = parent_l;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parent_l), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, parent_l);
    return parent_l;
}

static void fixtureSetup(muxserver_admission_fixture_t *fixture, uint32_t capture_capacity)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kServerTestBufferSize, kMuxFrameLength * 2U);

    fixture->capture = memoryAllocate(max(capture_capacity, 1U));
    twfRequire(fixture->capture != NULL, "failed to allocate MuxServer admission capture storage");
    fixture->trace.capture          = fixture->capture;
    fixture->trace.capture_capacity = capture_capacity;

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->mux != NULL, "failed to create the MuxServer admission fixture tunnel");
    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->next);

    muxserver_tstate_t *ts                = tunnelGetState(fixture->mux);
    ts->flow_control                         = kMuxReactive;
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
    ts->initial_child_idle_timeout_ms     = 60000;
    ts->active_child_idle_timeout_ms      = 60000;
    ts->memory_high_watermark_percent     = 85;
    ts->memory_low_watermark_percent      = 75;
    ts->workers_count                     = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});

    muxserverTestBind(fixture->mux);
    fixture->chain   = twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->mux, fixture->next}, 3, false);
    g_server_fixture = fixture;
}

static void fixtureTeardown(muxserver_admission_fixture_t *fixture)
{
    for (uint32_t i = 0; i < fixture->parent_count; ++i)
    {
        line_t *parent_l = fixture->parents[i];
        if (parent_l == NULL)
        {
            continue;
        }

        if (lineIsAlive(parent_l))
            tunnelCloseFrom(fixture->prev, parent_l);
        twfReleaseObservedLine(parent_l);
        fixture->parents[i] = NULL;
    }

    if (fixture->env.worker.dispatch.phase == kDispatchRunning)
        muxTestStopWorker(fixture->mux, &fixture->env.worker);
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "MuxServer fixture retained an aggregate child reservation");
    twfRequireNoLeakedBuffers();

    twfChainDestroy(fixture->chain);
    memoryFree(fixture->capture);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->mux);
    tunnelDestroy(fixture->next);
    g_server_fixture = NULL;
    twfWorkerEnvTeardown(&fixture->env);
}

static void sendFrame(muxserver_admission_fixture_t *fixture, line_t *parent_l, mux_cid_t cid, uint8_t flags,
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
    tunnelNextUpstreamPayload(fixture->prev, parent_l, frame);
    muxTestSettle();
}

static void requireCloseFrame(const muxserver_admission_fixture_t *fixture, mux_cid_t cid)
{
    twfRequireEqualU32(fixture->trace.capture_len, kMuxFrameLength, "rejection emitted the wrong byte count");
    const uint8_t  *raw = fixture->capture;
    const mux_cid_t encoded_cid =
        ((mux_cid_t) raw[4] << 24U) | ((mux_cid_t) raw[5] << 16U) | ((mux_cid_t) raw[6] << 8U) | (mux_cid_t) raw[7];
    twfRequire(raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == kMuxFlagClose && encoded_cid == cid,
               "rejection emitted a malformed Close frame");
}

static input_result_t destroyParentOnRejection(tunnel_t *prev, line_t *parent_l, input_t *input)
{
    sbuf_t                        *buf     = inputTake(input);
    muxserver_admission_fixture_t *fixture = g_server_fixture;
    twfRequire(fixture != NULL && prev == fixture->prev, "re-entrant rejection reached the wrong previous tunnel");
    ++fixture->trace.prev_payload;
    twfCapture(&fixture->trace, buf);
    lineReuseBuffer(parent_l, buf);

    tunnelCloseFrom(prev, parent_l);
    return kInputReady;
}

static void destroyChildDuringInit(tunnel_t *next, line_t *child_l)
{
    muxserver_admission_fixture_t *fixture = g_server_fixture;
    twfRequire(fixture != NULL && next == fixture->next, "child Init reached the wrong next tunnel");
    ++fixture->trace.next_init;
    tunnelCloseFrom(next, child_l);
}

static void destroyParentDuringChildInit(tunnel_t *next, line_t *child_l)
{
    discard                        child_l;
    muxserver_admission_fixture_t *fixture = g_server_fixture;
    twfRequire(fixture != NULL && next == fixture->next, "parent-destroying Init reached the wrong next tunnel");
    ++fixture->trace.next_init;

    requestParentLoss(fixture);
}

static void caseExactPerParentCapPreservesSiblings(void)
{
    twfSetCase("MuxServer admits exactly the per-parent cap and rejects the next CID");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    line_t             *parent_l = fixtureCreateParent(&fixture);
    muxserver_tstate_t *ts       = tunnelGetState(fixture.mux);
    ts->limits.max_children      = 3;

    sendFrame(&fixture, parent_l, 101, kMuxFlagOpen, 0);
    sendFrame(&fixture, parent_l, 205, kMuxFlagOpen, 0);
    sendFrame(&fixture, parent_l, 409, kMuxFlagOpen, 0);
    muxserver_lstate_t *parent_ls = lineGetState(parent_l, fixture.mux);
    twfRequireEqualU32(parent_ls->children_count, 3, "the exact per-parent cap was not admitted");
    twfRequireEqualU32(fixture.trace.next_init, 3, "an admitted child was not initialized exactly once");

    sendFrame(&fixture, parent_l, 811, kMuxFlagOpen, 0);
    twfRequire(lineIsAlive(parent_l), "ordinary resource rejection closed the parent");
    twfRequireEqualU32(parent_ls->children_count, 3, "resource rejection changed the sibling set");
    twfRequireEqualU32(fixture.trace.next_init, 3, "resource rejection allocated a temporary child");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 3, "resource rejection changed aggregate reservations");
    requireCloseFrame(&fixture, 811);

    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 205, kMuxFlagData, 0x5A);
    twfRequireEqualU32(fixture.trace.next_payload, 1, "an admitted sibling stopped carrying Data");
    twfRequire(fixture.capture[0] == 0x5A, "the admitted sibling Data byte was corrupted");
    fixtureTeardown(&fixture);
}

static void caseAggregateCapAcrossParentsReusesOneReleasedSlot(void)
{
    twfSetCase("MuxServer aggregate cap spans parents and one destruction releases one slot");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, 2U * kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 3;
    ts->memory_fallback_max_live_children = 3;
    line_t *first_parent                  = fixtureCreateParent(&fixture);
    line_t *second_parent                 = fixtureCreateParent(&fixture);

    sendFrame(&fixture, first_parent, 11, kMuxFlagOpen, 0);
    sendFrame(&fixture, first_parent, 13, kMuxFlagOpen, 0);
    sendFrame(&fixture, second_parent, 17, kMuxFlagOpen, 0);
    sendFrame(&fixture, second_parent, 19, kMuxFlagOpen, 0);
    muxserver_lstate_t *second_parent_ls = lineGetState(second_parent, fixture.mux);
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 3, "aggregate cap was overrun across parents");
    twfRequireEqualU32(
        second_parent_ls->children_count, 1, "aggregate rejection allocated a child on the second parent");

    muxserver_lstate_t *first_parent_ls = lineGetState(first_parent, fixture.mux);
    line_t             *victim_l        = first_parent_ls->child_next->l;
    lineRef(victim_l);
    tunnelCloseFrom(fixture.next, victim_l);
    twfRequireOwnedLineReclaimed(victim_l, "MuxServer aggregate slot release");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       2,
                       "one child destruction did not release exactly one slot");

    sendFrame(&fixture, second_parent, 23, kMuxFlagOpen, 0);
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 3, "the released aggregate slot was not reusable");
    twfRequireEqualU32(
        second_parent_ls->children_count, 2, "the replacement child was not attached to the requesting parent");
    fixtureTeardown(&fixture);
}

static void caseRejectedOpenRefillIgnoresWallClockChanges(void)
{
    twfSetCase("MuxServer rejected-Open refill follows elapsed time across wall-clock changes");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    muxserver_tstate_t *ts = tunnelGetState(fixture.mux);
    ts->limits.max_children = 1;
    line_t *parent_l       = fixtureCreateParent(&fixture);
    sendFrame(&fixture, parent_l, 101, kMuxFlagOpen, 0);

    muxserver_lstate_t           *parent_ls = lineGetState(parent_l, fixture.mux);
    muxserver_rejection_bucket_t *bucket    = &parent_ls->parent_state->rejection_bucket;
    bucket->tokens                          = 2;
    fixture.env.loop->cur_hrtime            = 10000U * 1000U;
    fixture.env.loop->cur_time_ms           = 50000;
    sendFrame(&fixture, parent_l, 102, kMuxFlagOpen, 0);
    twfRequireEqualU32(bucket->tokens, 1, "the initial rejection did not consume one token");

    fixture.trace.capture_len     = 0;
    fixture.env.loop->cur_hrtime  = 10500U * 1000U;
    fixture.env.loop->cur_time_ms = 3650000;
    sendFrame(&fixture, parent_l, 103, kMuxFlagOpen, 0);
    twfRequireEqualU32(bucket->tokens, 0, "a forward wall-clock change refilled rejection tokens early");
    requireCloseFrame(&fixture, 103);

    fixture.trace.capture_len     = 0;
    fixture.env.loop->cur_hrtime  = 11000U * 1000U;
    fixture.env.loop->cur_time_ms = 10000;
    sendFrame(&fixture, parent_l, 104, kMuxFlagOpen, 0);
    twfRequireEqualU32(bucket->tokens,
                       kMuxServerRejectedOpenRefillPerSecond - 1U,
                       "a backward wall-clock change postponed elapsed rejection refill");
    requireCloseFrame(&fixture, 104);

    fixture.trace.capture_len     = 0;
    fixture.env.loop->cur_time_ms = 7250000;
    sendFrame(&fixture, parent_l, 105, kMuxFlagOpen, 0);
    twfRequireEqualU32(bucket->tokens,
                       kMuxServerRejectedOpenRefillPerSecond - 2U,
                       "a repeated wall-clock change refilled tokens without elapsed time");
    requireCloseFrame(&fixture, 105);
    twfRequire(lineIsAlive(parent_l), "wall-clock changes closed an otherwise permitted parent");
    twfRequireEqualU32(parent_ls->children_count, 1, "rejection refill changed the admitted sibling");
    twfRequireEqualU32(fixture.trace.next_init, 1, "rejected Opens created a child during clock changes");
    fixtureTeardown(&fixture);
}

static void caseMemoryAdmissionDrivesProductionParser(void)
{
    twfSetCase("MuxServer production Open parser honors pressure hysteresis and stale fallback");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, 6U * kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 5;
    ts->memory_fallback_max_live_children = 2;
    line_t *parent_l                      = fixtureCreateParent(&fixture);

    system_load_state_t sampler = {0};
    twfRequire(systemLoadSamplerTryInit(&sampler), "failed to initialize the parser memory sampler");
    server_memory_provider_t provider = {.host_total     = 1000,
                                         .host_available = 500,
                                         .cgroup_limit   = 1000,
                                         .cgroup_current = 500,
                                         .result         = kSystemMemoryProviderOk,
                                         .cgroup_limited = true};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    systemLoadSamplerSetMemoryTestHooks(&sampler, serverMemoryProvider, serverMemoryNow, &provider);
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;
    muxserver_lstate_t *parent_ls      = lineGetState(parent_l, fixture.mux);

    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish abundant parser memory");
    sendFrame(&fixture, parent_l, 31, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 1, "fresh abundant memory did not admit an Open");

    provider.host_available = 150;
    atomicStoreU64Relaxed(&provider.now_ms, 200);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish host pressure");
    sendFrame(&fixture, parent_l, 37, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 1, "fresh host pressure admitted an Open");

    provider.host_available = 200;
    atomicStoreU64Relaxed(&provider.now_ms, 300);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish hysteresis-band memory");
    sendFrame(&fixture, parent_l, 41, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 1, "the hysteresis band reopened parser admission");

    provider.host_available = 300;
    provider.cgroup_current = 700;
    atomicStoreU64Relaxed(&provider.now_ms, 400);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish recovered memory");
    sendFrame(&fixture, parent_l, 43, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 2, "low-watermark recovery did not reopen parser admission");

    provider.cgroup_current = 900;
    atomicStoreU64Relaxed(&provider.now_ms, 500);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish finite-cgroup pressure");
    sendFrame(&fixture, parent_l, 47, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 2, "finite-cgroup pressure admitted an Open");

    atomicStoreU64Relaxed(&provider.now_ms, 1601);
    sendFrame(&fixture, parent_l, 53, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 2, "a stale snapshot reopened a pressure-closed parser gate");

    atomicStoreU64Relaxed(&ts->memory_admission_state, 0);
    sendFrame(&fixture, parent_l, 59, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 2, "stale fallback exceeded its conservative live-child ceiling");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    fixtureTeardown(&fixture);
}

static void caseReserveBoundaryAndTwoConditionRecovery(void)
{
    twfSetCase("MuxServer production parser applies reserve equality and both recovery low-water conditions");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, 4U * kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 8;
    ts->memory_fallback_max_live_children = 2;
    ts->memory_reserve                    = 100;
    line_t *parent_l                      = fixtureCreateParent(&fixture);

    server_memory_provider_t provider = {.host_total     = 1000,
                                         .host_available = 500,
                                         .cgroup_limit   = 200,
                                         .cgroup_current = 50,
                                         .result         = kSystemMemoryProviderOk,
                                         .cgroup_limited = true};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    system_load_state_t sampler = {0};
    twfRequire(systemLoadSamplerTryInit(&sampler), "failed to initialize isolated reserve sampler");
    systemLoadSamplerSetMemoryTestHooks(&sampler, serverMemoryProvider, serverMemoryNow, &provider);
    discard              systemLoadSamplerUpdate(&sampler);
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;
    muxserver_lstate_t *parent_ls      = lineGetState(parent_l, fixture.mux);
    sendFrame(&fixture, parent_l, 301, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 1, "abundant reserve baseline did not admit a sibling");

    provider.cgroup_current = 100;
    atomicStoreU64Relaxed(&provider.now_ms, 200);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish reserve-equality snapshot");
    fixture.trace.capture_len  = 0;
    const uint32_t init_before = fixture.trace.next_init;
    sendFrame(&fixture, parent_l, 302, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 302);
    twfRequireEqualU32(parent_ls->children_count, 1, "reserve equality allocated a child");
    twfRequireEqualU32(fixture.trace.next_init, init_before, "reserve equality initialized a rejected child");
    twfRequire(lineIsAlive(parent_l), "reserve equality destroyed the parent or sibling");

    provider.cgroup_current = 101;
    atomicStoreU64Relaxed(&provider.now_ms, 300);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish below-reserve snapshot");
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 303, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 303);
    twfRequireEqualU32(parent_ls->children_count, 1, "below-reserve pressure allocated a child");

    provider.cgroup_limit   = 1000;
    provider.cgroup_current = 800;
    atomicStoreU64Relaxed(&provider.now_ms, 400);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish percentage-only recovery blocker");
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 304, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 304);
    twfRequireEqualU32(
        parent_ls->children_count, 1, "headroom alone reopened the gate above the percentage low watermark");

    provider.cgroup_current = 700;
    atomicStoreU64Relaxed(&provider.now_ms, 500);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish complete recovery snapshot");
    sendFrame(&fixture, parent_l, 305, kMuxFlagOpen, 0);
    twfRequireEqualU32(
        parent_ls->children_count, 2, "both percentage and reserve recovery conditions did not reopen admission");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    fixtureTeardown(&fixture);
}

static void caseInitialProviderStatusUsesImmediateFallback(system_memory_provider_result_t result,
                                                           uint32_t fallback_ceiling, const char *case_name)
{
    twfSetCase(case_name);
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 8;
    ts->memory_fallback_max_live_children = fallback_ceiling;
    line_t *parent_l                      = fixtureCreateParent(&fixture);

    server_memory_provider_t provider = {.result = result};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    system_load_state_t sampler = {0};
    twfRequire(systemLoadSamplerTryInit(&sampler), "failed to initialize isolated initial-status sampler");
    systemLoadSamplerSetMemoryTestHooks(&sampler, serverMemoryProvider, serverMemoryNow, &provider);
    discard              systemLoadSamplerUpdate(&sampler);
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;
    muxserver_lstate_t *parent_ls      = lineGetState(parent_l, fixture.mux);

    for (uint32_t index = 0; index < fallback_ceiling; ++index)
    {
        sendFrame(&fixture, parent_l, 400U + index, kMuxFlagOpen, 0);
    }
    twfRequireEqualU32(parent_ls->children_count,
                       fallback_ceiling,
                       "initial provider status did not admit exactly the fallback ceiling");
    const uint32_t init_before = fixture.trace.next_init;
    fixture.trace.capture_len  = 0;
    sendFrame(&fixture, parent_l, 499, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 499);
    twfRequireEqualU32(
        parent_ls->children_count, fallback_ceiling, "initial provider fallback exceeded its configured ceiling");
    twfRequireEqualU32(fixture.trace.next_init, init_before, "initial provider fallback allocated a rejected child");
    twfRequire(lineIsAlive(parent_l), "initial provider fallback rejection destroyed the parent");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    fixtureTeardown(&fixture);
}

static void caseLastValidFreshnessThenFallback(void)
{
    twfSetCase("MuxServer retains last-valid memory through one second then switches to fallback");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 5;
    ts->memory_fallback_max_live_children = 2;
    line_t                  *parent_l     = fixtureCreateParent(&fixture);
    server_memory_provider_t provider = {.host_total = 1000, .host_available = 500, .result = kSystemMemoryProviderOk};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    system_load_state_t sampler = {0};
    twfRequire(systemLoadSamplerTryInit(&sampler), "failed to initialize last-valid sampler");
    systemLoadSamplerSetMemoryTestHooks(&sampler, serverMemoryProvider, serverMemoryNow, &provider);
    discard              systemLoadSamplerUpdate(&sampler);
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;
    muxserver_lstate_t *parent_ls      = lineGetState(parent_l, fixture.mux);
    sendFrame(&fixture, parent_l, 501, kMuxFlagOpen, 0);

    provider.result = kSystemMemoryProviderUnavailable;
    atomicStoreU64Relaxed(&provider.now_ms, 200);
    discard systemLoadSamplerUpdate(&sampler);
    atomicStoreU64Relaxed(&provider.now_ms, 1100);
    sendFrame(&fixture, parent_l, 502, kMuxFlagOpen, 0);
    twfRequireEqualU32(
        parent_ls->children_count, 2, "last-valid snapshot was not honored at the inclusive freshness deadline");

    atomicStoreU64Relaxed(&provider.now_ms, 1101);
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 503, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 503);
    twfRequireEqualU32(parent_ls->children_count, 2, "stale data did not switch to the fallback ceiling");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    fixtureTeardown(&fixture);
}

static void caseFreshAbundantUsesButNeverBypassesHardCeiling(void)
{
    twfSetCase("MuxServer fresh abundant memory returns to but never bypasses the aggregate hard ceiling");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 3;
    ts->memory_fallback_max_live_children = 1;
    line_t                  *parent_l     = fixtureCreateParent(&fixture);
    server_memory_provider_t provider = {.host_total = 1000, .host_available = 900, .result = kSystemMemoryProviderOk};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    system_load_state_t sampler = {0};
    twfRequire(systemLoadSamplerTryInit(&sampler), "failed to initialize abundant sampler");
    systemLoadSamplerSetMemoryTestHooks(&sampler, serverMemoryProvider, serverMemoryNow, &provider);
    discard              systemLoadSamplerUpdate(&sampler);
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;
    muxserver_lstate_t *parent_ls      = lineGetState(parent_l, fixture.mux);
    sendFrame(&fixture, parent_l, 601, kMuxFlagOpen, 0);
    sendFrame(&fixture, parent_l, 602, kMuxFlagOpen, 0);
    sendFrame(&fixture, parent_l, 603, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 3, "abundant memory remained at the fallback ceiling");
    fixture.trace.capture_len  = 0;
    const uint32_t init_before = fixture.trace.next_init;
    sendFrame(&fixture, parent_l, 604, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 604);
    twfRequireEqualU32(parent_ls->children_count, 3, "abundant memory bypassed the hard ceiling");
    twfRequireEqualU32(fixture.trace.next_init, init_before, "hard-ceiling rejection allocated a child");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    fixtureTeardown(&fixture);
}

static void caseUnlimitedHardCeilingRetainsOtherAdmissionGates(void)
{
    twfSetCase("MuxServer unlimited aggregate admission retains per-parent, fallback and pressure gates");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = 0;
    ts->limits.max_children               = 1;
    ts->memory_fallback_max_live_children = 2;
    line_t *parent_l                      = fixtureCreateParent(&fixture);

    server_memory_provider_t provider = {.host_total = 1000, .host_available = 500, .result = kSystemMemoryProviderOk};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    system_load_state_t sampler = {0};
    twfRequire(systemLoadSamplerTryInit(&sampler), "failed to initialize unlimited parser sampler");
    systemLoadSamplerSetMemoryTestHooks(&sampler, serverMemoryProvider, serverMemoryNow, &provider);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish fresh unlimited parser memory");
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;
    muxserver_lstate_t *parent_ls      = lineGetState(parent_l, fixture.mux);

    // Seed only aggregate accounting so the production Open crosses the former limit without huge line allocation.
    atomicStoreRelaxed(&ts->live_children_count, 262144U);
    sendFrame(&fixture, parent_l, 801, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 1, "unlimited aggregate admission rejected a fresh Open");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       262145U,
                       "production Open retained the former aggregate child ceiling");
    sendFrame(&fixture, parent_l, 802, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 802);
    twfRequireEqualU32(parent_ls->children_count, 1, "unlimited aggregate admission bypassed the per-parent cap");

    ts->limits.max_children = 4;
    provider.result  = kSystemMemoryProviderUnavailable;
    atomicStoreU64Relaxed(&provider.now_ms, 1101);
    discard systemLoadSamplerUpdate(&sampler);
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 803, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 803);
    twfRequireEqualU32(parent_ls->children_count, 1, "unlimited hard cap bypassed fallback with a larger live count");

    // Remove the synthetic accounting before testing real child reclamation and teardown.
    discard atomicSubExplicit(&ts->live_children_count, 262144U, memory_order_relaxed);
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 804, kMuxFlagOpen, 0);
    twfRequireEqualU32(parent_ls->children_count, 2, "unlimited hard cap did not admit below the fallback ceiling");
    sendFrame(&fixture, parent_l, 805, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 805);
    twfRequireEqualU32(parent_ls->children_count, 2, "unlimited hard cap exceeded the fallback ceiling");

    provider.result         = kSystemMemoryProviderOk;
    provider.host_available = 150;
    atomicStoreU64Relaxed(&provider.now_ms, 1200);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish unlimited parser memory pressure");
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 806, kMuxFlagOpen, 0);
    requireCloseFrame(&fixture, 806);
    twfRequireEqualU32(parent_ls->children_count, 2, "unlimited hard cap bypassed memory pressure");

    provider.host_available = 500;
    atomicStoreU64Relaxed(&provider.now_ms, 1300);
    twfRequire(systemLoadSamplerUpdate(&sampler), "failed to publish unlimited parser memory recovery");
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 807, kMuxFlagOpen, 0);
    twfRequireEqualU32(
        parent_ls->children_count, 3, "fresh recovery retained the unlimited hard cap's fallback ceiling");
    twfRequireEqualU32(fixture.trace.next_init, 3, "unlimited admission initialized a rejected child");
    twfRequire(lineIsAlive(parent_l), "ordinary unlimited admission rejections destroyed the parent");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    fixtureTeardown(&fixture);
}

static void caseRejectionCanDestroyParentReentrantly(void)
{
    twfSetCase("MuxServer rejection callback may destroy the borrowed parent re-entrantly");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    line_t             *parent_l = fixtureCreateParent(&fixture);
    muxserver_tstate_t *ts       = tunnelGetState(fixture.mux);
    ts->limits.max_children      = 1;
    sendFrame(&fixture, parent_l, 61, kMuxFlagOpen, 0);

    fixture.prev->fnPayloadD = destroyParentOnRejection;
    sendFrame(&fixture, parent_l, 67, kMuxFlagOpen, 0);
    twfRequire(! lineIsAlive(fixture.parents[0]), "the synthetic parent owner did not reclaim its line");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "re-entrant parent destruction retained the child reservation");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "re-entrant parent destruction did not finish its child");
    requireCloseFrame(&fixture, 67);
    fixtureTeardown(&fixture);
}

static void caseChildInitCanDestroyOnlyChild(void)
{
    twfSetCase("MuxServer child Init may destroy only the new owned child");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, kMuxFrameLength);
    line_t             *parent_l = fixtureCreateParent(&fixture);
    muxserver_tstate_t *ts       = tunnelGetState(fixture.mux);
    fixture.next->fnInitU        = destroyChildDuringInit;

    sendFrame(&fixture, parent_l, 71, kMuxFlagOpen, 0);
    muxserver_lstate_t *parent_ls = lineGetState(parent_l, fixture.mux);
    twfRequire(lineIsAlive(parent_l), "child-only Init rejection destroyed the parent");
    twfRequireEqualU32(parent_ls->children_count, 0, "child-only Init rejection retained its CID entry");
    twfRequireEqualU32((uint32_t) mux_child_map_t_size(&parent_ls->parent_state->child_map),
                       0,
                       "child-only Init rejection retained its CID index entry");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "child-only Init rejection retained its reservation");
    requireCloseFrame(&fixture, 71);
    fixtureTeardown(&fixture);
}

static void caseChildInitCanDestroyParent(void)
{
    twfSetCase("MuxServer child Init may destroy the parent and new child");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, 0);
    discard             fixtureCreateParent(&fixture);
    muxserver_tstate_t *ts = tunnelGetState(fixture.mux);
    fixture.next->fnInitU  = destroyParentDuringChildInit;

    sendFrame(&fixture, fixture.parents[0], 73, kMuxFlagOpen, 0);
    twfRequire(! lineIsAlive(fixture.parents[0]), "child Init did not let the parent owner reclaim its line");
    twfRequireEqualU32(fixture.trace.next_init, 1, "the re-entrant child Init ran more than once");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "parent loss did not finish the new owned child");
    twfRequireEqualU32((uint32_t) atomicLoadRelaxed(&ts->live_children_count),
                       0,
                       "parent-destroying child Init retained its reservation");
    fixtureTeardown(&fixture);
}

static void caseClosedCidCannotAffectReuse(void)
{
    twfSetCase("MuxServer retires a closed CID independently of the old service drain");
    muxserver_admission_fixture_t fixture;
    fixtureSetup(&fixture, 128);
    line_t             *parent_l = fixtureCreateParent(&fixture);
    muxserver_tstate_t *ts       = tunnelGetState(fixture.mux);
    sendFrame(&fixture, parent_l, 79, kMuxFlagOpen, 0);
    muxserver_lstate_t *parent = lineGetState(parent_l, fixture.mux);
    line_t             *old    = muxFindChildByConnectionId(parent, 79)->l;
    lineRef(old);
    twfParkPayload(&fixture.gate, fixture.next, old, true);
    twfRequire(fixture.trace.prev_payload == 1 && fixture.trace.capture_len == kMuxFrameLength &&
                   fixture.capture[3] == kMuxFlagFlowPause,
               "the old service hold did not pause its CID");
    fixture.trace.capture_len = 0;
    sendFrame(&fixture, parent_l, 79, kMuxFlagData, 0x11);
    sendFrame(&fixture, parent_l, 79, kMuxFlagClose, 0);
    sendFrame(&fixture, parent_l, 79, kMuxFlagData, 0x22);
    twfRequire(! muxFindChildByConnectionId(parent, 79) && ! lineTunnelIsAttached(old, fixture.mux) &&
                   lineQueuedCost(old, true).bytes == 1 && linePayloadParked(old, true),
               "peer Close kept a CID routable while draining or admitted late Data");
    sendFrame(&fixture, parent_l, 79, kMuxFlagOpen, 0);
    muxserver_lstate_t *fresh = muxFindChildByConnectionId(parent, 79);
    twfRequire(fresh && fresh->l != old && atomicLoadRelaxed(&ts->live_children_count) == 2,
               "retired service lost its slot or blocked a new CID generation");
    sendFrame(&fixture, parent_l, 79, kMuxFlagData, 0x33);
    tunnelResumeInput(fixture.next, old, true);
    twfRequire(fixture.trace.next_payload == 1 && fixture.capture[0] == 0x33 && ! fixture.trace.next_finish,
               "stale Resume changed the new service or released an independent gate");
    twfReleasePayload(&fixture.gate);
    muxTestSettle();
    twfRequire(! lineIsAlive(old) && fixture.trace.next_payload == 2 && fixture.capture[1] == 0x11 &&
                   fixture.trace.next_finish == 1 && muxFindChildByConnectionId(parent, 79) == fresh &&
                   atomicLoadRelaxed(&ts->live_children_count) == 1 && ! fixture.trace.prev_finish &&
                   fixture.trace.prev_payload == 1,
               "old service retirement disturbed the new generation");
    twfRequireOwnedLineReclaimed(old, "MuxServer retired CID");
    fixtureTeardown(&fixture);
}

static bool     parent_output_close_in_init;
static bool     parent_output_release_in_init;

static void parentOutputInit(tunnel_t *next, line_t *child)
{
    muxserver_lstate_t *state     = lineGetState(child, g_server_fixture->mux);
    const bool          inherited = state->parent->parent_state->output.sources_throttled;
    twfRequire(tunnelInputHeld(g_server_fixture->mux, child, false) == inherited,
               "MuxServer did not install the current writer gate before service Init");
    sbuf_t *buf               = bufferpoolGetSmallBuffer(g_server_fixture->env.pool);
    sbufSetLength(buf, 1);
    tunnelPrevDownstreamPayload(next, child, buf);
    if (parent_output_release_in_init)
    {
        tunnelReleaseInput(g_server_fixture->prev, state->parent->l, false);
        twfRequire(! tunnelConsumerPaused(g_server_fixture->mux, state->parent->l, false),
                   "carrier pressure did not clear during service Init");
    }
    if (parent_output_close_in_init)
        tunnelCloseFrom(next, child);
}

typedef enum
{
    kKeepCarrierPaused,
    kReleaseInInit,
    kCloseInInit,
    kLossOnWriterPause,
    kLossOnInheritedPause
} startup_action_t;

static void caseParentGateDuringInit(bool aggregate, startup_action_t action)
{
    twfSetCase(aggregate ? "MuxServer installs the high-water gate before service Init"
                         : "MuxServer queues Init output below high water while the carrier is paused");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 128);
    muxserver_tstate_t *ts           = tunnelGetState(f.mux);
    ts->limits.parent_write_pause_threshold  = aggregate ? 1 : kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = 0;
    line_t *parent                   = fixtureCreateParent(&f);
    tunnelHoldPressure(f.prev, parent, false);
    f.next->fnInitU               = parentOutputInit;
    parent_output_close_in_init = false;
    parent_output_release_in_init = false;
    lineRef(parent);
    sendFrame(&f, parent, 101, kMuxFlagOpen, 0);
    if (action != kLossOnWriterPause)
    {
        muxserver_lstate_t *state = lineGetState(parent, f.mux);
        muxserver_lstate_t *first = muxFindChildByConnectionId(state, 101);
        twfRequire(first && ! f.trace.prev_payload && muxOutputCount(&state->parent_state->output) == 1 &&
                       tunnelInputHeld(f.mux, first->l, false) == aggregate &&
                       tunnelConsumerPaused(f.next, first->l, false) == aggregate,
                   "carrier Pause failed to stop output or applied pressure at the wrong charge");
        parent_output_close_in_init   = action == kCloseInInit;
        parent_output_release_in_init = action == kReleaseInInit;
        sendFrame(&f, parent, 102, kMuxFlagOpen, 0);
    }
    if (action == kLossOnWriterPause || action == kLossOnInheritedPause)
    {
        muxserver_lstate_t *state  = lineGetState(parent, f.mux);
        muxserver_lstate_t *writer = muxFindChildByConnectionId(state, action == kLossOnWriterPause ? 101 : 102);
        twfRequire(writer && tunnelConsumerPaused(f.next, writer->l, false), "writer was not paused at carrier loss");
        requestParentLoss(&f);
        twfRequire(! lineIsAlive(parent), "writer or inherited hold kept the parent alive");
    }
    else
    {
        muxserver_lstate_t *state = lineGetState(parent, f.mux);
        if (action == kReleaseInInit)
        {
            muxserver_lstate_t *second = muxFindChildByConnectionId(state, 102);
            twfRequire(second != NULL && ! second->child_flow.parent_write_paused,
                       "Init completion retained obsolete parent gate");
        }
        else
        {
            twfRequire(f.trace.prev_payload == 0, "Init output bypassed parent Pause");
            muxserver_lstate_t *second = muxFindChildByConnectionId(state, 102);
            if (aggregate)
                twfRequire(second && linePayloadParked(second->l, false) &&
                               lineQueuedCost(second->l, false).bytes == 1 &&
                               muxOutputCount(&state->parent_state->output) == 1,
                           "early service write bypassed the inherited gate");
        }
        tunnelReleaseInput(f.prev, parent, false);
        muxTestSettle();
        muxserver_lstate_t *first = muxFindChildByConnectionId(state, 101);
        twfRequire(first && ! tunnelConsumerPaused(f.next, first->l, false), "startup kept the producer paused");
        twfRequire(muxOutputCharge(&state->parent_state->output) == 0 &&
                       f.trace.prev_payload_bytes ==
                           2 * (kMuxFrameLength + 1) + (action == kCloseInInit ? kMuxFrameLength : 0),
                   "startup did not preserve both service writes and the ordered Finish");
    }
    lineUnref(parent);
    fixtureTeardown(&f);
}

static void caseServerFlowControlSettings(void)
{
    twfSetCase("MuxServer selects Reactive Mux or Credit Mux and validates the associated settings");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kServerTestBufferSize, kMuxFrameLength);
    const uint32_t previous = GSTATE.ram_profile;
    GSTATE.ram_profile      = kRamProfileS1Memory;
    node_t    missing       = {0};
    tunnel_t *defaults      = muxserverTunnelCreate(&missing);
    twfRequire(defaults != NULL, "MuxServer rejected a node with no settings");
    const muxserver_tstate_t *state = tunnelGetState(defaults);
    twfRequire(state->flow_control == kMuxReactive && state->selector_source == kMuxSelectorDefault &&
                   ! state->adaptive_window,
               "MuxServer must inherit Reactive Mux when settings are omitted");
    muxserverTunnelDestroy(defaults, wwLifecycleProcessShutdown());
    for (size_t i = 0; i < ARRAY_SIZE(muxSelectorCases); ++i)
    {
        const mux_selector_case_t *test = &muxSelectorCases[i];
        node_t                     node = {.node_settings_json = cJSON_Parse(test->json)};
        twfRequire(node.node_settings_json != NULL, "invalid constructor test input");
        tunnel_t *mux = muxserverTunnelCreate(&node);
        twfRequire((mux != NULL) == (test->flow_control != 0), test->json);
        if (mux != NULL)
        {
            const muxserver_tstate_t *ts = tunnelGetState(mux);
            twfRequire(ts->flow_control == test->flow_control, test->json);
            twfRequire(ts->selector_source == test->source, test->json);
            twfRequire(ts->adaptive_window == test->adaptive, test->json);
            mux->onPrepare(mux);
            muxserverTunnelDestroy(mux, wwLifecycleProcessShutdown());
        }
        cJSON_Delete(node.node_settings_json);
    }
    GSTATE.ram_profile = previous;
    twfWorkerEnvTeardown(&env);
}

#include "muxserver_credit_admission_cases.h"

enum
{
    kServicePause,
    kServiceBlock,
    kServiceEmptyBlock,
    kServiceDeferred,
    kServiceExpired,
    kServiceLost
};

static void finishService(tunnel_t *next, line_t *child)
{
    twfNextFinish(next, child);
    if (g_server_fixture->close_case == kServiceDeferred)
        tunnelDeferFinish(next, child);
}

static void serviceCleanup(tunnel_t *next, line_t *child, line_cleanup_reason_t reason)
{
    discard next;
    if (child == g_server_fixture->service && reason == kLineCleanupAbort)
        ++g_server_fixture->aborts;
}

static void pauseServiceDuringInit(tunnel_t *next, line_t *child)
{
    twfNextInit(next, child);
    muxserver_admission_fixture_t *f = g_server_fixture;
    twfRequire(f->service == NULL, "coalesced Open started its child twice");
    f->service = child;
    lineRef(child);
    if (f->close_case == kServiceBlock || f->close_case == kServiceExpired || f->close_case == kServiceLost)
        twfParkPayload(&g_server_fixture->gate, next, child, true);
    else
        tunnelHoldPressure(next, child, true);
    for (unsigned i = 0; i < f->init_feedback; ++i)
        tunnelPrevDownstreamEst(next, child);
}

static input_result_t pauseAfterLastFrame(tunnel_t *next, line_t *child, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(child == g_server_fixture->service && sbufGetLength(buf) == 5 &&
                   memoryCompare(sbufGetRawPtr(buf), "start", 5) == 0,
               "queued first frame changed");
    twfRecordNextPayload(next, child, buf);
    if (g_server_fixture->close_case == kServiceEmptyBlock || g_server_fixture->close_case == kServiceDeferred)
        twfParkPayload(&g_server_fixture->gate, next, child, true);
    else
        tunnelHoldPressure(next, child, true);
    return kInputReady;
}

static void caseOpenDataClose(bool credit, unsigned feedback, unsigned close_case)
{
    twfSetCase(credit ? "Credit Mux ordered service startup and close"
                      : "Reactive Mux ordered service startup and close");
    muxserver_admission_fixture_t f;
    fixtureSetup(&f, 256);
    f.init_feedback            = feedback;
    f.close_case               = close_case;
    f.next->fnFinishU          = finishService;
    f.next->onLineCleanup      = serviceCleanup;
    f.next->fnInitU            = pauseServiceDuringInit;
    f.next->fnPayloadU         = pauseAfterLastFrame;
    line_t             *parent = credit ? createCreditParent(&f, 1) : fixtureCreateParent(&f);
    muxserver_lstate_t *state  = lineGetState(parent, f.mux);
    sbuf_t             *frames = bufferpoolGetLargeBuffer(f.env.pool);
    writeFrameHeader(sbufAppendSpaceInPlace(frames, kMuxFrameLength), 0, kMuxFlagOpen, 37);
    writeFrameHeader(sbufAppendSpaceInPlace(frames, kMuxFrameLength), 5, kMuxFlagData, 37);
    sbufAppendBytesInPlace(frames, "start", 5);
    writeFrameHeader(sbufAppendSpaceInPlace(frames, kMuxFrameLength), 0, kMuxFlagClose, 37);
    tunnelNextUpstreamPayload(f.prev, parent, frames);
    muxTestSettle();
    twfRequire(f.service && f.trace.next_init == 1, "coalesced Open failed to initialize the service once");
    const bool lost = close_case == kServiceLost || close_case == kServiceExpired;
    if (credit)
    {
        twfRequire(lineIsAlive(f.service) && ! f.trace.next_payload && ! f.trace.next_finish,
                   "Credit Data or Close overtook the Pause from service Init");
        requirePendingCloses(state, 1);
        tunnelReleaseInput(f.next, f.service, true);
        muxTestSettle();
        twfRequire(lineIsAlive(f.service) && f.trace.next_payload == 1 && ! f.trace.next_finish,
                   "Credit Close overtook the Pause from the last write");
        tunnelReleaseInput(f.next, f.service, true);
    }
    else if (close_case == kServiceBlock || lost)
    {
        twfRequire(lineIsAlive(f.service) && ! f.trace.next_payload && ! f.trace.next_finish &&
                       ! state->children_count && ! lineTunnelIsAttached(f.service, f.mux) &&
                       linePayloadParked(f.service, true) && lineQueuedCost(f.service, true).bytes == 5 &&
                       lineQueuedCost(f.service, true).charge == muxChildQueueUsage(state->parent_state).charge &&
                       lineHasCloseDeadline(f.service),
                   "queued Init did not protect the blocked first frame and its ordered close");
        requirePendingCloses(state, 1);
        if (close_case == kServiceExpired)
            muxAdvanceToDeadline(f.service);
        if (close_case == kServiceLost)
            tunnelFailLine(f.next, f.service);
        else
            twfReleasePayload(&f.gate);
    }
    else if (close_case == kServiceDeferred)
    {
        twfRequire(tunnelFinishIsDeferred(f.next, f.service) && lineHasCloseDeadline(f.service) &&
                       f.trace.next_payload == 1 && f.trace.next_finish == 1,
                   "empty gate withheld Finish or its deadline");
        requirePendingCloses(state, 1);
        tunnelCompleteFinish(f.next, f.service);
    }
    muxTestSettle();
    twfRequire(f.trace.next_payload == ! lost && f.trace.next_finish == ! lost && f.aborts == lost &&
                   ! lineIsAlive(f.service) && ! state->children_count &&
                   muxChildQueueUsage(state->parent_state).charge == 0,
               "peer Close did not settle the service once");
    requirePendingCloses(state, credit ? 1 : 0);
    twfReleaseObservedLine(f.service);
    if (credit)
    {
        sendFrame(&f, parent, 37, kMuxFlagDone, 0);
        twfRequire(! muxCreditCount(state->parent_state->credit), "DONE retained the closed session");
        requirePendingCloses(state, 0);
    }
    twfRequire(lineCanStartWork(parent, f.mux) && ! f.trace.prev_finish, "service shutdown killed the carrier");
    fixtureTeardown(&f);
    muxClockUs = 0;
}

int main(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "failed to create MuxServer statistics logger");
    loggerSetLevel(logger, LOG_LEVEL_INFO);
    loggerSetHandler(logger, captureParentStats);
    for (unsigned i = 63; i <= 65; ++i)
    {
        for (unsigned scenario = kServicePause; scenario <= kServiceLost; ++scenario)
            caseOpenDataClose(false, i, scenario);
        caseOpenDataClose(true, i, kServicePause);
    }
    caseServerFlowControlSettings();
    caseCreditHandshakeOrder();
    caseCreditIdleReset();
    caseCreditRejectionAndReuse();
    caseCreditReplyAndFinishInInit();
    caseCreditWriterDeadline(false);
    caseCreditWriterDeadline(true);
    caseCreditDetachedFirstRequest();
    caseCreditFinishDuringFirstRequest(false);
    caseCreditFinishDuringFirstRequest(true);
    caseCreditPeerCloseAfterBlockedHandoff();
    caseCreditWorkerStopsBeforeParent();
    for (unsigned aggregate = 0; aggregate < 2; ++aggregate)
    {
        caseParentGateDuringInit(aggregate != 0, kKeepCarrierPaused);
        caseParentGateDuringInit(aggregate != 0, kReleaseInInit);
        caseParentGateDuringInit(aggregate != 0, kCloseInInit);
    }
    caseParentGateDuringInit(true, kLossOnWriterPause);
    caseParentGateDuringInit(true, kLossOnInheritedPause);
    caseExactPerParentCapPreservesSiblings();
    caseAggregateCapAcrossParentsReusesOneReleasedSlot();
    caseRejectedOpenRefillIgnoresWallClockChanges();
    caseMemoryAdmissionDrivesProductionParser();
    caseReserveBoundaryAndTwoConditionRecovery();
    caseInitialProviderStatusUsesImmediateFallback(
        kSystemMemoryProviderUnavailable, 2, "MuxServer initially unavailable sampler uses immediate fallback");
    caseInitialProviderStatusUsesImmediateFallback(
        kSystemMemoryProviderUnsupported, 1, "MuxServer initially unsupported sampler uses immediate fallback");
    caseLastValidFreshnessThenFallback();
    caseFreshAbundantUsesButNeverBypassesHardCeiling();
    caseUnlimitedHardCeilingRetainsOtherAdmissionGates();
    caseRejectionCanDestroyParentReentrantly();
    caseChildInitCanDestroyOnlyChild();
    caseChildInitCanDestroyParent();
    caseClosedCidCannotAffectReuse();

    networkloggerDestroy();
    printf("muxserver_admission_reentrancy_test: all cases passed\n");
    return 0;
}
