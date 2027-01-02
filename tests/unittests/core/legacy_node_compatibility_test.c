/*
 * Covers: legacy node compatibility; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: The included implementation/API and the deterministic inputs shown below; no integration
 * topology is implied.
 * Cases: libraryDirectory, verifyRejectedLibrary, verifyExternalNodeAbiV3
 * Checks: Missing and previous external-node ABI versions are rejected before calling nodeGet;
 * the current external node agrees on state layout, stream and packet input and admission. The
 * host checks normal pressure, cancels and rearms a producer retry and checks Finish, cleanup,
 * packet events, lifecycle hooks on both owner workers and destruction after incomplete startup.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.external_node_abi_v3_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "fixtures/packet_workers.h"
#include "fixtures/worker_shutdown.h"
#include "lifecycle_node_abi_fixture.h"
#include "managers/node_manager.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "node_builder/node_library.h"

#ifdef OS_WIN
#include <windows.h>
#else
#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>
#endif

#ifndef MISSING_NODE_LIBRARY_PATH
#error "MISSING_NODE_LIBRARY_PATH is required"
#endif
#ifndef MISMATCHED_NODE_LIBRARY_PATH
#error "MISMATCHED_NODE_LIBRARY_PATH is required"
#endif
#ifndef EXTERNAL_NODE_ABI_V3_LIBRARY_PATH
#error "EXTERNAL_NODE_ABI_V3_LIBRARY_PATH is required"
#endif

typedef void (*RejectedResetCounters)(void);
typedef unsigned int (*RejectedGetGetterCalls)(void);
typedef void (*LifecycleReset)(void);
typedef void (*LifecycleSetHost)(lifecycle_node_fixture_host_t);
typedef void (*LifecycleGetSnapshot)(lifecycle_node_fixture_snapshot_t *);
typedef bool (*LifecycleLineIsAlive)(const line_t *);

typedef struct worker_stage_driver_s
{
    tunnel_t     *tunnel;
    worker_t     *worker;
    wcond_mutex_t condition_mutex;
    wcondvar_t    condition;
    unsigned int  command;
    unsigned int  completed;
} worker_stage_driver_t;

static bool copyFile(const char *source, const char *destination)
{
    FILE *input = fopen(source, "rb");
    if (input == NULL)
    {
        return false;
    }
    FILE *output = fopen(destination, "wb");
    if (output == NULL)
    {
        fclose(input);
        return false;
    }

    bool    ok = true;
    uint8_t block[16384];
    for (;;)
    {
        size_t count = fread(block, 1, sizeof(block), input);
        if (count != 0 && fwrite(block, 1, count, output) != count)
        {
            ok = false;
            break;
        }
        if (count != sizeof(block))
        {
            ok = ! ferror(input);
            break;
        }
    }
    ok = fclose(output) == 0 && ok;
    fclose(input);
    return ok;
}

static const char *libraryExtension(void)
{
#ifdef OS_WIN
    return ".dll";
#elif defined(OS_APPLE)
    return ".dylib";
#else
    return ".so";
#endif
}

static void libraryDirectory(const char *source, char *directory, size_t directory_size)
{
    const char *slash = strrchr(source, '/');
#ifdef OS_WIN
    const char *backslash = strrchr(source, '\\');
    if (backslash != NULL && (slash == NULL || backslash > slash))
    {
        slash = backslash;
    }
#endif
    require(slash != NULL, "fixture library path has no directory");
    const size_t length = (size_t) (slash - source);
    require(length < directory_size, "fixture library directory is too long");
    memoryCopy(directory, source, length);
    directory[length] = '\0';
}

static void stageCandidate(const char *source, const char *directory, const char *type, char *candidate,
                           size_t candidate_size)
{
    const hash_t hash   = calcHashBytes(type, strlen(type));
    const int    length = snprintf(
        candidate, candidate_size, "%s/ww-node-%016llx%s", directory, (unsigned long long) hash, libraryExtension());
    require(length > 0 && (size_t) length < candidate_size, "fixture candidate path is too long");
    require(copyFile(source, candidate), "failed to stage node fixture library");
}

static void *openLibrary(const char *path)
{
#ifdef OS_WIN
    return (void *) LoadLibraryA(path);
#else
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
}

static void closeLibrary(void *handle)
{
#ifdef OS_WIN
    FreeLibrary((HMODULE) handle);
#else
    dlclose(handle);
#endif
}

static void deleteLibrary(const char *path)
{
#ifdef OS_WIN
    DeleteFileA(path);
#else
    unlink(path);
#endif
}

static void loadSymbol(void *handle, const char *name, void *out, size_t size)
{
#ifdef OS_WIN
    FARPROC symbol = GetProcAddress((HMODULE) handle, name);
#else
    void *symbol = dlsym(handle, name);
#endif
    require(symbol != NULL, "fixture witness symbol is missing");
    memoryCopy(out, &symbol, size);
}

static void verifyRejectedLibrary(const char *path, const char *directory, const char *type)
{
    char candidate[MAX_PATH];
    stageCandidate(path, directory, type, candidate, sizeof(candidate));
    void *handle = openLibrary(candidate);
    require(handle != NULL, "failed to open rejected node fixture");

    RejectedResetCounters  reset     = NULL;
    RejectedGetGetterCalls get_calls = NULL;
    loadSymbol(handle, "rejectedNodeResetCounters", &reset, sizeof(reset));
    loadSymbol(handle, "rejectedNodeGetGetterCalls", &get_calls, sizeof(get_calls));
    reset();

    node_t node = nodelibraryLoadByTypeName(type);
    require(node.createHandle == NULL, "incompatible external-node ABI was accepted");
    require(get_calls() == 0, "node getter ran before external-node ABI rejection");

    closeLibrary(handle);
    deleteLibrary(candidate);
}

static void runWorkerStage(tunnel_t *tunnel, worker_t *worker, unsigned int command)
{
    require(currentThreadOwnsWorker(worker->wid) && worker->loop && getCurrentWorkerLoop() == worker->loop,
            "lifecycle thread does not own the registered worker and its loop");
    if (command == 1)
        twfBeginWorkerQuiesce(worker);
    else
        twfDrainWorkerDispatch(worker);

    wloopEnterOperation();
    if (command == 1)
        tunnel->onWorkerQuiesce(tunnel, worker->wid);
    else
        tunnel->onWorkerStop(tunnel, worker->wid);
    wloopLeaveOperation(worker->loop);
}

#ifdef OS_WIN
static DWORD WINAPI workerStageThread(void *argument)
#else
static void *workerStageThread(void *argument)
#endif
{
    worker_stage_driver_t *driver = argument;
    worker_t              *worker = driver->worker;
    workerBindCurrentThread(worker);
    for (unsigned int command = 1; command <= 2; ++command)
    {
        condmutexLock(&driver->condition_mutex);
        while (driver->command < command)
        {
            condvarWait(&driver->condition, &driver->condition_mutex);
        }
        condmutexUnlock(&driver->condition_mutex);

        runWorkerStage(driver->tunnel, worker, command);

        condmutexLock(&driver->condition_mutex);
        driver->completed = command;
        condvarBroadCast(&driver->condition);
        condmutexUnlock(&driver->condition_mutex);
    }
    workerUnbindCurrentThread();
#ifdef OS_WIN
    return 0;
#else
    return NULL;
#endif
}

static void driveWorkerStage(worker_stage_driver_t *driver, unsigned int command)
{
    // Serialize the two owners so the module can record one deterministic trace.
    runWorkerStage(driver->tunnel, getWorker(0), command);
    condmutexLock(&driver->condition_mutex);
    driver->command = command;
    condvarBroadCast(&driver->condition);
    while (driver->completed < command)
    {
        condvarWait(&driver->condition, &driver->condition_mutex);
    }
    condmutexUnlock(&driver->condition_mutex);
}

static void verifyExternalNodeAbiV3(const char *path, const char *directory)
{
    const char *type = "LifecycleV2Fixture";
    char        candidate[MAX_PATH];
    stageCandidate(path, directory, type, candidate, sizeof(candidate));
    void *handle = openLibrary(candidate);
    require(handle != NULL, "failed to open current external-node ABI fixture");

    LifecycleReset        reset         = NULL;
    LifecycleSetHost      set_host      = NULL;
    LifecycleGetSnapshot  get_snapshot  = NULL;
    LifecycleLineIsAlive  is_alive      = NULL;
    loadSymbol(handle, "lifecycleNodeFixtureReset", &reset, sizeof(reset));
    loadSymbol(handle, "lifecycleNodeFixtureSetHost", &set_host, sizeof(set_host));
    loadSymbol(handle, "lifecycleNodeFixtureGetSnapshot", &get_snapshot, sizeof(get_snapshot));
    loadSymbol(handle, "lifecycleNodeFixtureLineIsAlive", &is_alive, sizeof(is_alive));
    set_host((lifecycle_node_fixture_host_t) {
        .allocate = memoryAllocate, .stream = inputStream, .take = inputTake, .destroy = sbufDestroy});
    reset();

    node_t node = nodelibraryLoadByTypeName(type);
    require(node.createHandle != NULL, "current external-node ABI fixture was rejected");
    require(node.flags == (kNodeFlagChainEnd | kNodeFlagPreferLargeTcpBuffers) &&
                node.layer_group == kNodeLayerAnything &&
                node.layer_group_prev_node == (kNodeLayer3 | kNodeLayer4Stream) &&
                node.layer_group_next_node == kNodeLayerNone,
            "external node and host disagree on terminal metadata");
    require(nodemanagerCreateTunnelInstance(&node), "current external-node ABI tunnel construction failed");
    tunnel_t *tunnel = node.instance;
    require(tunnel != NULL && tunnelGetNode(tunnel) == &node, "external tunnel and descriptor disagree on ownership");
    lifecycle_node_fixture_snapshot_t snapshot;
    get_snapshot(&snapshot);
    require(tunnel->required_input_upstream == 19 && tunnel->required_input_downstream == 0 &&
                snapshot.tunnel_state_offset == offsetof(tunnel_t, state) &&
                (uintptr_t) tunnelGetState(tunnel) % kCpuLineCacheSize == 0,
            "external node and host disagree on tunnel state offset or alignment");
    require(snapshot.worker_size == sizeof(worker_t) && snapshot.worker_wid_offset == offsetof(worker_t, wid),
            "external node and host disagree on worker array stride or worker ID offset");
    require(snapshot.tcp_pcb_size == sizeof(struct tcp_pcb) &&
                snapshot.tcp_snd_buf_offset == offsetof(struct tcp_pcb, snd_buf),
            "external node and host disagree on the TCP PCB layout used by tcp_sndbuf");
    node_t          source = {.type                  = (char *) "HostSource",
                              .flags                 = kNodeFlagChainHead,
                              .layer_group           = kNodeLayerAnything,
                              .layer_group_prev_node = kNodeLayerNone,
                              .layer_group_next_node = kNodeLayer3 | kNodeLayer4Stream};
    node_t          middle = {.type                  = (char *) "HostRelay",
                              .flags                 = kNodeFlagNone,
                              .layer_group           = kNodeLayerAnything,
                              .layer_group_prev_node = kNodeLayerSameAsNext,
                              .layer_group_next_node = kNodeLayerSameAsPrev};
    twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);
    tunnel_t        owner = {.node = &source, .lstate_size = kCpuLineCacheSize};
    tunnel_chain_t *chain = tunnelchainCreate(getWorkersCount());
    // The host relay adds one dispatch slot without moving the terminal's relative protocol offset.
    tunnel_t *relay = tunnelCreate(&middle, 0, 0);
    require(relay != NULL, "failed to create a host relay");
    tunnelBind(&owner, relay);
    tunnelBind(relay, tunnel);
    require(tunnelchainInsert(chain, &owner) && tunnelchainInsert(chain, relay) && tunnelchainInsert(chain, tunnel),
            "failed to assemble the external fixture chain");
    require(tunnel->chain_index == 2 && tunnel->lstate_offset == owner.lstate_size,
            "host did not assign the external terminal its own slot after the stateless relay");
    require(nodeLayerSolveChain(chain, NULL), "external terminal does not fit the host chain");
    require(chain->prefer_large_tcp_buffers, "host ignored the external terminal's TCP buffer preference");
    // Both layers remain possible. Exercise both callback paths on the same module instance.
    chain->contains_packet_node = true;
    require(tunnelchainFinalize(chain), "failed to finalize external fixture chain");
    line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    require(is_alive(packet), "external node missed the worker packet line's chain hold");
    const size_t state_at = lineStateOffset(chain->tunnels.len);
    require(state_at > sizeof(line_t) && sizeof(line_t) + packet->slot_bytes == state_at,
            "worker packet line omitted the inline dispatch slots");
    tunnelNextUpstreamInit(&owner, packet);
    sbuf_t *packet_item = sbufCreate(0);
    sbufSetRecalculateChecksum(packet_item, true);
    tunnelNextUpstreamPayload(&owner, packet, packet_item);
    for (unsigned fail = 0; fail < 2; ++fail)
    {
        line_t *line = lineCreateForTunnel(&owner, 0);
        require(is_alive(line), "external node missed the idle creator's attachment");
        lineRef(line);
        require(atomicLoadU32Relaxed(&line->allocation_refs) == 2 && lineGetWID(line) == 0,
                "taking the observer reference changed the owner or lost the creator reference");
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
        tunnelNextUpstreamInit(&owner, line);
        tunnelNextUpstreamPayload(&owner, line, sbufCreate(0));
        get_snapshot(&snapshot);
        require(snapshot.stream_payloads == fail + 1 && snapshot.packet_payloads == 1 && ! snapshot.invalid_progress,
                "external terminal received the wrong input kind, count or packet metadata");
        require(line->slot_count == chain->tunnels.len && line->slot_bytes == packet->slot_bytes &&
                    snapshot.line_state_offset == state_at + owner.lstate_size,
                "external node and host disagree on line state offset");
        require(snapshot.normal_inits == fail + 1 && snapshot.init_admitted && lineCanStartWork(line, tunnel),
                "external terminal missed Init or started with admission closed");

        // Releasing pressure must never manufacture a progress callback.
        if (! fail)
        {
            tunnelHoldDownstreamInput(&owner, line);
            tunnelReleaseDownstreamInput(&owner, line);
            get_snapshot(&snapshot);
            require(! tunnelConsumerPaused(tunnel, line, false) && ! snapshot.producer_wakes &&
                        ! snapshot.invalid_progress,
                    "an idle pressure cycle ran the external producer");
        }

        // Only the host needs runtime symbols. Cancel the retry while the
        // consumer is still paused, keeping the creator and observer holds.
        tunnelHoldDownstreamInput(&owner, line);
        require(tunnelProduceDownstream(tunnel, line) == kTunnelFlowWaiting && tunnelRetryPending(tunnel, line, false),
                "downstream producer did not park a retry");
        tunnelCancelDownstreamRetry(tunnel, line);
        tunnelCancelDownstreamRetry(tunnel, line);
        require(! tunnelRetryPending(tunnel, line, false) && atomicLoadU32Relaxed(&line->allocation_refs) == 2,
                "canceling the external producer left a retry or changed the baseline references");

        // Rearm once even while this module handles an independent packet Resume.
        require(tunnelProduceDownstream(tunnel, line) == kTunnelFlowWaiting &&
                    tunnelProduceDownstream(tunnel, line) == kTunnelFlowWaiting &&
                    tunnelRetryPending(tunnel, line, false) && tunnelNotifyPressure(tunnel, line, false, false) &&
                    tunnelNotifyPending(tunnel, line, false, kNotifyPressure) &&
                    atomicLoadU32Relaxed(&line->allocation_refs) == 2,
                "downstream producer did not wait for one release");
        tunnelPacketNextUpstreamPause(&owner, packet);
        tunnelPacketNextUpstreamResume(&owner, packet);
        get_snapshot(&snapshot);
        require(snapshot.packet_pauses == fail + 1 && snapshot.packet_resumes == fail + 1 &&
                    tunnelConsumerPaused(tunnel, line, false) && snapshot.producer_wakes == fail &&
                    ! snapshot.invalid_progress,
                "packet pressure missed its handlers or affected the waiting normal producer");
        if (fail)
            tunnelFailLine(&owner, line);
        else
        {
            tunnelReleaseDownstreamInput(&owner, line);
            get_snapshot(&snapshot);
            require(snapshot.producer_wakes == 1 && snapshot.protocol_wakes == 1 && ! snapshot.invalid_progress &&
                        ! tunnelRetryPending(tunnel, line, false) &&
                        tunnelProduceDownstream(tunnel, line) == kTunnelFlowProceed,
                    "the host did not wake the external producer once after release");
            tunnelCloseFrom(&owner, line);
        }
        get_snapshot(&snapshot);
        require(snapshot.producer_wakes == 1 && snapshot.protocol_wakes == 1 && ! snapshot.invalid_progress &&
                    snapshot.packet_pauses == fail + 1 && snapshot.packet_resumes == fail + 1,
                "retirement restarted the external producer or used the packet handler");
        require(snapshot.normal_finishes == 1 && snapshot.finish_retiring,
                "external terminal expected one graceful Finish with admission closed and none on Abort");
        require(snapshot.normal_cleanups == 1 && snapshot.abort_cleanups == fail && snapshot.cleanup_retiring,
                "external cleanup ran with the wrong admission, count or reason");
        require(! lineIsAlive(line) && ! is_alive(line) && line->aborting == fail &&
                    atomicLoadU32Relaxed(&line->allocation_refs) == 1,
                "external node and host disagree on retirement or the remaining observer reference");
        lineUnref(line);
    }
    tunnelNextUpstreamFinish(&owner, packet);
    get_snapshot(&snapshot);
    require(snapshot.packet_finishes == 1 && is_alive(packet) && tunnelIsEnabledForLine(tunnel, packet) &&
                snapshot.normal_cleanups == 1 && snapshot.abort_cleanups == 1,
            "packet Finish missed the external terminal or retired its worker packet line");

    worker_stage_driver_t driver = {.tunnel = tunnel, .worker = getWorker(1)};
    condmutexInit(&driver.condition_mutex);
    condvarInit(&driver.condition);

#ifdef OS_WIN
    HANDLE thread = CreateThread(NULL, 0, workerStageThread, &driver, 0, NULL);
    require(thread != NULL, "failed to create lifecycle worker thread");
#else
    pthread_t thread;
    require(pthread_create(&thread, NULL, workerStageThread, &driver) == 0, "failed to create lifecycle worker thread");
#endif

    tunnel->onQuiesceRequest(tunnel);
    driveWorkerStage(&driver, 1);
    tunnel->onQuiesceWait(tunnel);
    driveWorkerStage(&driver, 2);
#ifdef OS_WIN
    require(WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0, "failed to join lifecycle worker thread");
    CloseHandle(thread);
#else
    require(pthread_join(thread, NULL) == 0, "failed to join lifecycle worker thread");
#endif
    tunnel->onStop(tunnel);
    twfPacketWorkersTeardown(&workers);
    tunnel->onDestroy(tunnel, wwLifecycleProcessShutdown());
    node.instance = NULL;
    tunnelDestroy(relay);
    tunnelchainDestroy(chain);

    get_snapshot(&snapshot);
    const uintptr_t main_thread = snapshot.events[0].thread;
    const uintptr_t peer_thread = snapshot.events[2].thread;
    require(main_thread != peer_thread, "worker 1 lifecycle hooks ran on the main thread");
    const lifecycle_fixture_event_t expected[] = {
        {kLifecycleFixtureQuiesceRequest, kInvalidWID, main_thread},
        {kLifecycleFixtureWorkerQuiesce, 0, main_thread},
        {kLifecycleFixtureWorkerQuiesce, 1, peer_thread},
        {kLifecycleFixtureQuiesceWait, kInvalidWID, main_thread},
        {kLifecycleFixtureWorkerStop, 0, main_thread},
        {kLifecycleFixtureWorkerStop, 1, peer_thread},
        {kLifecycleFixtureStop, kInvalidWID, main_thread},
        {kLifecycleFixtureDestroy, kInvalidWID, main_thread},
    };
    require(snapshot.count == ARRAY_SIZE(expected), "lifecycle fixture did not receive every stage");
    for (unsigned int i = 0; i < ARRAY_SIZE(expected); ++i)
    {
        require(snapshot.events[i].stage == expected[i].stage, "lifecycle stages ran out of order");
        require(snapshot.events[i].wid == expected[i].wid, "lifecycle stage received the wrong worker id");
        require(snapshot.events[i].thread == expected[i].thread, "lifecycle stage ran on the wrong thread");
    }
    require(snapshot.destroy_context.scope == kWwLifecycleProcessShutdown &&
                snapshot.destroy_context.close_policy == kWwLifecycleCloseGraceful,
            "external node lost the process shutdown context at destruction");

    contvarDestroy(&driver.condition);
    condmutexDestroy(&driver.condition_mutex);

    // An inactive instance receives a rollback context without any stop callback.
    reset();
    require(nodemanagerCreateTunnelInstance(&node), "inactive external-node construction failed");
    node.instance->onDestroy(node.instance, wwLifecycleStartupRollback());
    node.instance = NULL;
    get_snapshot(&snapshot);
    require(snapshot.count == 1 && snapshot.events[0].stage == kLifecycleFixtureDestroy &&
                snapshot.events[0].thread == main_thread &&
                snapshot.destroy_context.scope == kWwLifecycleStartupRollback &&
                snapshot.destroy_context.close_policy == kWwLifecycleCloseAbortive,
            "external node lost the rollback context at destruction");

    nodelibraryCleanup();
    closeLibrary(handle);
    deleteLibrary(candidate);
}

int main(void)
{
    testCaseSet("legacy_node_compatibility_test");
    char directory[MAX_PATH];
#ifdef OS_WIN
    char  executable[MAX_PATH];
    DWORD length = GetModuleFileNameA(NULL, executable, sizeof(executable));
    require(length > 0 && length < sizeof(executable), "fixture executable path is unavailable");
    libraryDirectory(executable, directory, sizeof(directory));
    require(SetCurrentDirectoryA(directory) != FALSE, "cannot access fixture DLL directory");
    require(WW_EXTERNAL_NODE_ABI_VERSION != 10u, "older hosts would accept a layout-tagged DLL");
#else
    libraryDirectory(EXTERNAL_NODE_ABI_V3_LIBRARY_PATH, directory, sizeof(directory));
#endif
    nodelibrarySetSearchPath(directory);

    verifyRejectedLibrary(MISSING_NODE_LIBRARY_PATH, directory, "MissingAbiFixture");
    verifyRejectedLibrary(MISMATCHED_NODE_LIBRARY_PATH, directory, "MismatchedAbiFixture");
#ifdef OS_WIN
    verifyRejectedLibrary(OTHER_ATOMIC_NODE_LIBRARY_PATH, directory, "OtherAtomicAbiFixture");
#endif
    verifyExternalNodeAbiV3(EXTERNAL_NODE_ABI_V3_LIBRARY_PATH, directory);

    puts("current external-node ABI tests passed");
    return 0;
}
