/*
 * Covers: muxserver admission concurrency; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: runAggregateCase, runParentBudgetCase
 * CTest: waterwall.muxserver_admission_concurrency_unit
 */
#include "MuxServer/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "wevent.h"

#include "wloop_internal.h"
#include "wthread.h"

enum
{
    kRaceWorkers       = 2,
    kRaceOpensPerRound = 4,
    kRaceBufferSize    = 4096,
};

typedef struct admission_race_fixture_s admission_race_fixture_t;

typedef struct admission_race_task_s
{
    admission_race_fixture_t *fixture;
    wid_t                     wid;
} admission_race_task_t;

typedef enum admission_race_command_e
{
    kAdmissionRaceCommandNone,
    kAdmissionRaceCommandConnect,
    kAdmissionRaceCommandDisconnect,
    kAdmissionRaceCommandOpen,
    kAdmissionRaceCommandDestroyOne,
    kAdmissionRaceCommandCleanupAndExit,
} admission_race_command_t;

typedef struct race_memory_provider_s
{
    atomic_ullong                   now_ms;
    system_memory_provider_result_t result;
} race_memory_provider_t;

struct admission_race_fixture_s
{
    master_pool_t             *large_masters[kRaceWorkers];
    master_pool_t             *small_masters[kRaceWorkers];
    master_pool_t             *medium_masters[kRaceWorkers];
    master_pool_t             *splice_masters[kRaceWorkers];
    master_pool_t             *wios_master;
    master_pool_t             *parent_master;
    buffer_pool_t             *pools[kRaceWorkers];
    threadsafe_generic_pool_t *wios_pools[kRaceWorkers];
    wloop_t                   *loops[kRaceWorkers];
    worker_t                   workers[kRaceWorkers];
    generic_pool_t            *parent_pools[kRaceWorkers];
    tunnel_chain_t            *chain;
    node_t                     node;
    tunnel_t                  *prev;
    tunnel_t                  *mux;
    tunnel_t                  *next;
    line_t                    *parents[kRaceWorkers];
    mux_cid_t                  current_cid[kRaceWorkers];
    mux_cid_t                  expected_child_close_cid[kRaceWorkers];
    atomic_uint                established[kRaceWorkers];
    atomic_uint                refused[kRaceWorkers];
    atomic_uint                admitted[kRaceWorkers];
    atomic_uint                rejected[kRaceWorkers];
    atomic_uint                finished[kRaceWorkers];
    atomic_uint                timer_counts[kRaceWorkers];
    atomic_uint                ready;
    atomic_uint                command_generation;
    atomic_uint                command_completed;
    atomic_uint                command;
    atomic_uint                destroy_wid;
    atomic_uint                opens_per_worker;
    atomic_uint                round;
    wthread_t                  threads[kRaceWorkers];
    admission_race_task_t      tasks[kRaceWorkers];
};

static admission_race_fixture_t *g_race_fixture;


static uint64_t raceMemoryNow(void *userdata)
{
    return atomicLoadU64Relaxed(&((race_memory_provider_t *) userdata)->now_ms);
}

static system_memory_provider_result_t raceMemoryProvider(void *userdata, system_memory_snapshot_t *snapshot)
{
    race_memory_provider_t *provider = userdata;
    if (provider->result != kSystemMemoryProviderOk)
    {
        return provider->result;
    }
    snapshot->host_total_bytes     = 1000;
    snapshot->host_available_bytes = 900;
    snapshot->cgroup_limited       = false;
    return kSystemMemoryProviderOk;
}

static void writeOpenFrame(uint8_t *out, mux_cid_t cid)
{
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    out[3] = kMuxFlagOpen;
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

static void racePrevEst(tunnel_t *prev, line_t *parent_l)
{
    admission_race_fixture_t *fixture = g_race_fixture;
    require(fixture != NULL && prev == fixture->prev && lineIsOnCurrentWorker(parent_l),
            "race parent Est reached the wrong previous tunnel or worker");
    atomicIncRelaxed(&fixture->established[lineGetWID(parent_l)]);
}

static void racePrevFinish(tunnel_t *prev, line_t *parent_l)
{
    admission_race_fixture_t *fixture = g_race_fixture;
    const wid_t               wid     = lineGetWID(parent_l);
    require(fixture != NULL && prev == fixture->prev && lineIsOnCurrentWorker(parent_l) &&
                fixture->parents[wid] == parent_l,
            "race parent Finish reached the wrong owner");
    static const uint8_t empty[sizeof(muxserver_lstate_t)] = {0};
    TEST_EQUAL_BYTES(TEST_FAILURE_EXIT,
                     lineGetState(parent_l, fixture->mux),
                     empty,
                     sizeof(empty),
                     "refused parent retained MuxServer state at Finish");
    atomicIncRelaxed(&fixture->refused[wid]);
    fixture->parents[wid] = NULL;
    lineDestroy(parent_l);
}

static void racePrevPayload(tunnel_t *prev, line_t *parent_l, sbuf_t *buf)
{
    admission_race_fixture_t *fixture = g_race_fixture;
    require(fixture != NULL && prev == fixture->prev, "race rejection reached the wrong previous tunnel");
    const wid_t wid = lineGetWID(parent_l);
    require(wid < kRaceWorkers && lineIsOnCurrentWorker(parent_l),
            "race rejection ran outside its parent owner worker");
    require(sbufGetLength(buf) == kMuxFrameLength, "race rejection emitted the wrong frame length");
    const uint8_t  *bytes      = sbufGetRawPtr(buf);
    const mux_cid_t actual_cid = readFrameCid(bytes);
    require(bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == kMuxFlagClose,
            "race parser emitted malformed Close bytes");
    if (fixture->expected_child_close_cid[wid] != 0)
    {
        require(actual_cid == fixture->expected_child_close_cid[wid],
                "explicit child destruction emitted Close for the wrong CID");
        fixture->expected_child_close_cid[wid] = 0;
        lineReuseBuffer(parent_l, buf);
        return;
    }
    require(actual_cid == fixture->current_cid[wid], "race rejection did not emit one matching Close");
    atomicIncRelaxed(&fixture->rejected[wid]);
    lineReuseBuffer(parent_l, buf);
}

static void raceNextInit(tunnel_t *next, line_t *child_l)
{
    admission_race_fixture_t *fixture = g_race_fixture;
    require(fixture != NULL && next == fixture->next && lineIsOnCurrentWorker(child_l),
            "admitted race child Init ran on the wrong worker");
    atomicIncRelaxed(&fixture->admitted[lineGetWID(child_l)]);
}

static void raceNextFinish(tunnel_t *next, line_t *child_l)
{
    admission_race_fixture_t *fixture = g_race_fixture;
    require(fixture != NULL && next == fixture->next && lineIsOnCurrentWorker(child_l),
            "race child Finish ran on the wrong worker");
    atomicIncRelaxed(&fixture->finished[lineGetWID(child_l)]);
}

static void raceSendOpen(admission_race_fixture_t *fixture, wid_t wid, mux_cid_t cid)
{
    fixture->current_cid[wid] = cid;
    sbuf_t *frame             = bufferpoolGetLargeBuffer(fixture->pools[wid]);
    sbufSetLength(frame, kMuxFrameLength);
    writeOpenFrame(sbufGetMutablePtr(frame), cid);
    muxserverTunnelUpStreamPayload(fixture->mux, fixture->parents[wid], frame);
}

static void racePublishTimerCount(admission_race_fixture_t *fixture, wid_t wid)
{
    muxserver_tstate_t *ts    = tunnelGetState(fixture->mux);
    const uint32_t      count = ts->worker_states[wid].child_idle_table == NULL
                                    ? 0
                                    : (uint32_t) localidletableGetItemCount(ts->worker_states[wid].child_idle_table);
    atomicStoreExplicit(&fixture->timer_counts[wid], count, memory_order_release);
}

static WTHREAD_ROUTINE(admissionRaceMain)
{
    admission_race_task_t    *task    = userdata;
    admission_race_fixture_t *fixture = task->fixture;
    const wid_t               wid     = task->wid;
    testWorkerBindWID(wid);
    atomicIncExplicit(&fixture->ready, memory_order_release);

    uint32_t observed_generation = 0;
    for (;;)
    {
        uint32_t generation;
        while ((generation = (uint32_t) atomicLoadExplicit(&fixture->command_generation, memory_order_acquire)) ==
               observed_generation)
        {
            YIELD_THREAD();
        }
        observed_generation = generation;
        const admission_race_command_t command =
            (admission_race_command_t) atomicLoadExplicit(&fixture->command, memory_order_relaxed);

        if (command == kAdmissionRaceCommandConnect && atomicLoadRelaxed(&fixture->established[wid]) == 0)
        {
            // After the first race only the refused worker retries.
            line_t *parent        = lineCreate(fixture->parent_pools, wid);
            fixture->parents[wid] = parent;
            addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(parent), IP_PROTO_TCP);
            const bool alive = lineCallWithRef(parent, tunnelNextUpStreamInit, fixture->prev);
            require(alive == (fixture->parents[wid] != NULL), "refusal did not destroy the parent during Init");
        }
        else if (command == kAdmissionRaceCommandOpen)
        {
            const uint32_t opens_per_worker =
                (uint32_t) atomicLoadExplicit(&fixture->opens_per_worker, memory_order_relaxed);
            const uint32_t round = (uint32_t) atomicLoadExplicit(&fixture->round, memory_order_relaxed);
            for (uint32_t index = 0; index < opens_per_worker; ++index)
            {
                const mux_cid_t cid = (round * 10000U) + ((mux_cid_t) wid * 1000U) + index + 1U;
                raceSendOpen(fixture, wid, cid);
            }
        }
        else if (command == kAdmissionRaceCommandDestroyOne &&
                 (wid_t) atomicLoadExplicit(&fixture->destroy_wid, memory_order_relaxed) == wid)
        {
            muxserver_lstate_t *parent_ls = lineGetState(fixture->parents[wid], fixture->mux);
            require(parent_ls->child_next != NULL, "selected race worker had no admitted child to destroy");
            fixture->expected_child_close_cid[wid] = parent_ls->child_next->connection_id;
            muxserverTunnelDownStreamFinish(fixture->mux, parent_ls->child_next->l);
            require(fixture->expected_child_close_cid[wid] == 0,
                    "explicit child destruction did not emit its matching Close");
        }
        else if ((command == kAdmissionRaceCommandDisconnect || command == kAdmissionRaceCommandCleanupAndExit) &&
                 fixture->parents[wid] != NULL)
        {
            tunnelNextUpStreamFinish(fixture->prev, fixture->parents[wid]);
            require(fixture->parents[wid] != NULL, "MuxServer reflected a parent Finish");
            lineDestroy(fixture->parents[wid]);
            fixture->parents[wid] = NULL;
        }

        if (command == kAdmissionRaceCommandCleanupAndExit)
        {
            muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
            muxserverTunnelOnWorkerStop(fixture->mux, wid, wwLifecycleProcessShutdown());
            require(ts->worker_states[wid].detached_registry.count == 0,
                    "aggregate race retained a detached child during teardown");
            require(ts->worker_states[wid].child_idle_table == NULL,
                    "aggregate race retained an idle table during teardown");
        }

        racePublishTimerCount(fixture, wid);
        atomicIncExplicit(&fixture->command_completed, memory_order_release);
        if (command == kAdmissionRaceCommandCleanupAndExit)
        {
            break;
        }
    }
    testWorkerUnbindWID();
    return 0;
}

static void raceFixtureSetup(admission_race_fixture_t *fixture, const char *settings)
{
    memoryZero(fixture, sizeof(*fixture));
    fixture->wios_master   = masterpoolCreateWithCapacity(32);
    fixture->parent_master = masterpoolCreateWithCapacity(32);
    require(fixture->wios_master != NULL && fixture->parent_master != NULL,
            "failed to create aggregate race shared pools");

    GSTATE.flag_initialized      = true;
    GSTATE.workers               = fixture->workers;
    GSTATE.workers_count         = kRaceWorkers;
    GSTATE.shortcut_buffer_pools = fixture->pools;
    GSTATE.shortcut_wios_pools   = fixture->wios_pools;
    GSTATE.shortcut_loops        = fixture->loops;

    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        fixture->large_masters[wid]  = masterpoolCreateWithCapacity(16);
        fixture->small_masters[wid]  = masterpoolCreateWithCapacity(16);
        fixture->medium_masters[wid] = masterpoolCreateWithCapacity(16);
        fixture->splice_masters[wid] = masterpoolCreateWithCapacity(16);
        require(fixture->large_masters[wid] != NULL && fixture->small_masters[wid] != NULL,
                "failed to create race buffer masters");
        fixture->pools[wid] = bufferpoolCreate(fixture->large_masters[wid],
                                               fixture->medium_masters[wid],
                                               fixture->small_masters[wid],
                                               8,
                                               kRaceBufferSize,
                                               MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                               kRaceBufferSize,
                                               min((uint32_t) (kRaceBufferSize), (uint32_t) SPLICE_PAYLOAD_LIMIT),
                                               kRaceBufferSize);
        fixture->wios_pools[wid] =
            threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(fixture->wios_master, sizeof(wio_t), 8);
        require(fixture->pools[wid] != NULL && fixture->wios_pools[wid] != NULL, "failed to create race worker pools");
        bufferpoolUpdateAllocationPaddings(fixture->pools[wid],
                                           kMuxFrameLength * 2U,
                                           kMuxFrameLength * 2U,
                                           kMuxFrameLength * 2U,
                                           kMuxFrameLength * 2U);
        testWorkerBindWID(wid);
        fixture->loops[wid] = wloopCreateWorker(WLOOP_FLAG_AUTO_FREE, fixture->pools[wid], wid);
        require(fixture->loops[wid] != NULL, "failed to create race worker loop");
        fixture->workers[wid]      = (worker_t) {.wid         = wid,
                                                 .loop        = fixture->loops[wid],
                                                 .buffer_pool = fixture->pools[wid],
                                                 .wios_pool   = fixture->wios_pools[wid]};
        fixture->parent_pools[wid] = genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(
            fixture->parent_master,
            sizeof(line_t) + tunnelGetCorrectAlignedLineStateSize(sizeof(muxserver_lstate_t)),
            4);
        require(fixture->parent_pools[wid] != NULL, "failed to create race parent line pool");
    }
    testWorkerUnbindWID();

    fixture->node.node_settings_json = cJSON_Parse(settings);
    require(fixture->node.node_settings_json != NULL, "invalid MuxServer race settings");
    fixture->prev = tunnelCreate(NULL, 0, 0);
    fixture->mux  = muxserverTunnelCreate(&fixture->node);
    fixture->next = tunnelCreate(NULL, 0, 0);
    require(fixture->prev != NULL && fixture->mux != NULL && fixture->next != NULL,
            "failed to create aggregate race tunnels");
    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->next);
    fixture->prev->fnEstD     = racePrevEst;
    fixture->prev->fnFinD     = racePrevFinish;
    fixture->prev->fnPayloadD = racePrevPayload;
    fixture->next->fnInitU    = raceNextInit;
    fixture->next->fnFinU     = raceNextFinish;

    fixture->chain                      = tunnelchainCreate(kRaceWorkers);
    fixture->chain->sum_line_state_size = fixture->mux->lstate_size;
    tunnelchainFinalize(fixture->chain);
    fixture->mux->chain = fixture->chain;
    fixture->mux->onPrepare(fixture->mux);
    g_race_fixture = fixture;

    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        fixture->tasks[wid] = (admission_race_task_t) {.fixture = fixture, .wid = wid};
        require(threadCreate(&fixture->threads[wid], admissionRaceMain, &fixture->tasks[wid]) == kWThreadErrorNone,
                "failed to create persistent registered aggregate worker");
    }
    while (atomicLoadExplicit(&fixture->ready, memory_order_acquire) != kRaceWorkers)
    {
        YIELD_THREAD();
    }
}

static uint32_t raceTotal(const atomic_uint values[kRaceWorkers])
{
    uint32_t total = 0;
    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        total += (uint32_t) atomicLoadRelaxed(&values[wid]);
    }
    return total;
}

static uint32_t raceTimerCount(const admission_race_fixture_t *fixture)
{
    uint32_t total = 0;
    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        total += (uint32_t) atomicLoadExplicit(&((admission_race_fixture_t *) (uintptr_t) fixture)->timer_counts[wid],
                                               memory_order_acquire);
    }
    return total;
}

static void runCommand(admission_race_fixture_t *fixture, admission_race_command_t command)
{
    atomicStoreExplicit(&fixture->command, (unsigned int) command, memory_order_relaxed);
    atomicStoreRelaxed(&fixture->command_completed, 0);
    atomicIncExplicit(&fixture->command_generation, memory_order_release);
    while (atomicLoadExplicit(&fixture->command_completed, memory_order_acquire) != kRaceWorkers)
    {
        YIELD_THREAD();
    }
}

static void runRace(admission_race_fixture_t *fixture, uint32_t opens_per_worker, uint32_t round)
{
    atomicStoreExplicit(&fixture->opens_per_worker, opens_per_worker, memory_order_relaxed);
    atomicStoreExplicit(&fixture->round, round, memory_order_relaxed);
    runCommand(fixture, kAdmissionRaceCommandOpen);
}

static void destroyOneChild(admission_race_fixture_t *fixture)
{
    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        if (atomicLoadRelaxed(&fixture->admitted[wid]) != 0)
        {
            atomicStoreExplicit(&fixture->destroy_wid, wid, memory_order_relaxed);
            runCommand(fixture, kAdmissionRaceCommandDestroyOne);
            return;
        }
    }
    require(false, "aggregate race had no admitted child to destroy");
}

static void raceFixtureTeardown(admission_race_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    runCommand(fixture, kAdmissionRaceCommandCleanupAndExit);
    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        require(threadJoin(fixture->threads[wid]) == 0, "failed to join persistent aggregate worker");
    }
    require(atomicLoadRelaxed(&ts->live_children_count) == 0,
            "aggregate race retained a live-child reservation during teardown");

    tunnelchainDestroy(fixture->chain);
    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        genericpoolDestroy(fixture->parent_pools[wid]);
        wloopDestroy(&fixture->loops[wid]);
        threadsafegenericpoolDestroy(fixture->wios_pools[wid]);
        bufferpoolDestroy(fixture->pools[wid]);
        masterpoolMakeEmpty(fixture->large_masters[wid]);
        masterpoolMakeEmpty(fixture->small_masters[wid]);
        masterpoolMakeEmpty(fixture->medium_masters[wid]);
        masterpoolMakeEmpty(fixture->splice_masters[wid]);
        masterpoolDestroy(fixture->large_masters[wid]);
        masterpoolDestroy(fixture->small_masters[wid]);
        masterpoolDestroy(fixture->medium_masters[wid]);
        masterpoolDestroy(fixture->splice_masters[wid]);
    }
    masterpoolDestroy(fixture->parent_master);
    masterpoolMakeEmpty(fixture->wios_master);
    masterpoolDestroy(fixture->wios_master);
    tunnelDestroy(fixture->prev);
    muxserverTunnelDestroy(fixture->mux, wwLifecycleProcessShutdown());
    cJSON_Delete(fixture->node.node_settings_json);
    tunnelDestroy(fixture->next);
    GSTATE.flag_initialized      = false;
    GSTATE.workers               = NULL;
    GSTATE.workers_count         = 0;
    GSTATE.shortcut_buffer_pools = NULL;
    GSTATE.shortcut_wios_pools   = NULL;
    GSTATE.shortcut_loops        = NULL;
    g_race_fixture               = NULL;
}

static void runAggregateCase(system_memory_provider_result_t memory_result, uint32_t hard_ceiling,
                             uint32_t fallback_ceiling, uint32_t expected_ceiling, const char *case_name)
{
    puts(case_name);
    admission_race_fixture_t fixture;
    raceFixtureSetup(&fixture, "{\"memory-reserve\":0,\"max-children\":32}");
    runCommand(&fixture, kAdmissionRaceCommandConnect);
    require(raceTotal(fixture.established) == kRaceWorkers && raceTotal(fixture.refused) == 0,
            "absent memory budget restricted parent admission");
    muxserver_tstate_t *ts                = tunnelGetState(fixture.mux);
    ts->max_live_children                 = hard_ceiling;
    ts->memory_fallback_max_live_children = fallback_ceiling;

    race_memory_provider_t provider = {.result = memory_result};
    atomicStoreU64Relaxed(&provider.now_ms, 100);
    system_load_state_t sampler = {0};
    require(systemLoadSamplerTryInit(&sampler), "failed to initialize aggregate race sampler");
    systemLoadSamplerSetMemoryTestHooks(&sampler, raceMemoryProvider, raceMemoryNow, &provider);
    discard              systemLoadSamplerUpdate(&sampler);
    system_load_state_t *saved_sampler = GSTATE.system_load;
    GSTATE.system_load                 = &sampler;

    runRace(&fixture, kRaceOpensPerRound, 1);
    require((uint32_t) atomicLoadRelaxed(&ts->live_children_count) == expected_ceiling,
            "production parser race exceeded or underfilled the aggregate ceiling");
    require(raceTotal(fixture.admitted) == expected_ceiling,
            "production parser race initialized the wrong number of children");
    require(raceTotal(fixture.rejected) == (kRaceWorkers * kRaceOpensPerRound) - expected_ceiling,
            "production parser race emitted the wrong number of matching Close frames");
    require(raceTimerCount(&fixture) == expected_ceiling,
            "production parser race timer count disagreed with reservations");
    for (wid_t wid = 0; wid < kRaceWorkers; ++wid)
    {
        require(lineIsAlive(fixture.parents[wid]), "aggregate resource rejection destroyed a parent");
    }

    destroyOneChild(&fixture);
    require((uint32_t) atomicLoadRelaxed(&ts->live_children_count) == expected_ceiling - 1U,
            "one production child destruction did not release exactly one aggregate slot");
    require(raceTimerCount(&fixture) == expected_ceiling - 1U,
            "one production child destruction did not release exactly one timer");
    const uint32_t admitted_before = raceTotal(fixture.admitted);
    const uint32_t rejected_before = raceTotal(fixture.rejected);
    const uint32_t replacement_admissions =
        hard_ceiling == 0 && memory_result == kSystemMemoryProviderOk ? kRaceWorkers : 1U;
    runRace(&fixture, 1, 2);
    require(raceTotal(fixture.admitted) == admitted_before + replacement_admissions &&
                raceTotal(fixture.rejected) == rejected_before + kRaceWorkers - replacement_admissions &&
                (uint32_t) atomicLoadRelaxed(&ts->live_children_count) ==
                    expected_ceiling - 1U + replacement_admissions,
            "racing replacement Opens did not honor the finite or unlimited aggregate ceiling");

    GSTATE.system_load = saved_sampler;
    systemLoadSamplerDestroy(&sampler);
    raceFixtureTeardown(&fixture);
}

static void runParentBudgetCase(const char *settings)
{
    puts(settings);
    admission_race_fixture_t fixture;
    raceFixtureSetup(&fixture, settings);
    runCommand(&fixture, kAdmissionRaceCommandConnect);
    require(raceTotal(fixture.established) == 1 && raceTotal(fixture.refused) == kRaceWorkers - 1,
            "workers did not share the single parent reservation");
    runCommand(&fixture, kAdmissionRaceCommandDisconnect);
    runCommand(&fixture, kAdmissionRaceCommandConnect);
    require(raceTotal(fixture.established) == kRaceWorkers && raceTotal(fixture.refused) == kRaceWorkers - 1,
            "refused worker could not reuse another worker's released reservation");
    raceFixtureTeardown(&fixture);
}

int main(void)
{
    testCaseSet("muxserver_admission_concurrency_test");
    const uint32_t previous_profile = GSTATE.ram_profile;
    GSTATE.ram_profile              = kRamProfileS1Memory;
    // Exactly one S1 parent (8 MiB input + 4 MiB output), then one byte short of two.
    runParentBudgetCase("{\"memory-budget\":12582912}");
    runParentBudgetCase("{\"flow-control\":\"credit\",\"memory-budget\":25165823}");
    runAggregateCase(
        kSystemMemoryProviderOk, 5, 2, 5, "MuxServer production parser races registered workers at the hard ceiling");
    runAggregateCase(kSystemMemoryProviderUnsupported,
                     6,
                     3,
                     3,
                     "MuxServer production parser races registered workers at the fallback ceiling");
    runAggregateCase(kSystemMemoryProviderOk,
                     0,
                     2,
                     kRaceWorkers * kRaceOpensPerRound,
                     "MuxServer production parser accounts for all concurrent Opens with no hard ceiling");
    runAggregateCase(kSystemMemoryProviderUnsupported,
                     0,
                     3,
                     3,
                     "MuxServer unlimited hard ceiling retains the fallback ceiling across registered workers");
    GSTATE.ram_profile = previous_profile;
    puts("muxserver_admission_concurrency_test: all cases passed");
    return 0;
}
