/*
 * Covers: legacy node compatibility; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: The included implementation/API and the deterministic inputs shown below; no integration
 * topology is implied.
 * Cases: libraryDirectory, verifyRejectedLibrary, verifyExternalNodeAbiV3
 * Checks: Missing and previous external-node ABI versions are rejected before calling nodeGet;
 * the current external node agrees on state layout and uses host dispatch, cleanup and packet bypass.
 * Lifecycle stages run in order.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.external_node_abi_v3_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "fixtures/worker_registry_fixture.h"
#include "lifecycle_node_abi_fixture.h"
#include "managers/node_manager.h"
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
typedef void (*LifecycleSetAllocator)(void *(*) (size_t) );
typedef void (*LifecycleGetSnapshot)(lifecycle_node_fixture_snapshot_t *);
typedef bool (*LifecycleLineIsAlive)(const line_t *);

typedef struct worker_stage_driver_s
{
    tunnel_t                     *tunnel;
    const ww_lifecycle_context_t *context;
    wcond_mutex_t                 condition_mutex;
    wcondvar_t                    condition;
    unsigned int                  command;
    unsigned int                  completed;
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

#ifdef OS_WIN
static DWORD WINAPI workerStageThread(void *argument)
#else
static void *workerStageThread(void *argument)
#endif
{
    worker_stage_driver_t *driver = argument;
    for (unsigned int command = 1; command <= 2; ++command)
    {
        condmutexLock(&driver->condition_mutex);
        while (driver->command < command)
        {
            condvarWait(&driver->condition, &driver->condition_mutex);
        }
        condmutexUnlock(&driver->condition_mutex);

        if (command == 1)
        {
            driver->tunnel->onWorkerQuiesce(driver->tunnel, 7, driver->context);
        }
        else
        {
            driver->tunnel->onWorkerStop(driver->tunnel, 7, driver->context);
        }

        condmutexLock(&driver->condition_mutex);
        driver->completed = command;
        condvarBroadCast(&driver->condition);
        condmutexUnlock(&driver->condition_mutex);
    }
#ifdef OS_WIN
    return 0;
#else
    return NULL;
#endif
}

static void driveWorkerStage(worker_stage_driver_t *driver, unsigned int command)
{
    condmutexLock(&driver->condition_mutex);
    driver->command = command;
    condvarBroadCast(&driver->condition);
    while (driver->completed < command)
    {
        condvarWait(&driver->condition, &driver->condition_mutex);
    }
    condmutexUnlock(&driver->condition_mutex);
}

static void observeForward(tunnel_t *t, line_t *line)
{
    discard t;
    line->watch_eof_while_paused = true;
}

static void observeInit(tunnel_t *t, line_t *line)
{
    require(lineCanStartWork(line, t), "external relay skipped its neighbor's Init");
}

static void verifyExternalNodeAbiV3(const char *path, const char *directory)
{
    const char *type = "LifecycleV2Fixture";
    char        candidate[MAX_PATH];
    stageCandidate(path, directory, type, candidate, sizeof(candidate));
    void *handle = openLibrary(candidate);
    require(handle != NULL, "failed to open current external-node ABI fixture");

    LifecycleReset        reset         = NULL;
    LifecycleSetAllocator set_allocator = NULL;
    LifecycleGetSnapshot  get_snapshot  = NULL;
    LifecycleLineIsAlive  is_alive      = NULL;
    loadSymbol(handle, "lifecycleNodeFixtureReset", &reset, sizeof(reset));
    loadSymbol(handle, "lifecycleNodeFixtureSetAllocator", &set_allocator, sizeof(set_allocator));
    loadSymbol(handle, "lifecycleNodeFixtureGetSnapshot", &get_snapshot, sizeof(get_snapshot));
    loadSymbol(handle, "lifecycleNodeFixtureLineIsAlive", &is_alive, sizeof(is_alive));
    set_allocator(memoryAllocate);
    reset();

    node_t node = nodelibraryLoadByTypeName(type);
    require(node.createHandle != NULL, "current external-node ABI fixture was rejected");
    tunnel_t *tunnel = nodemanagerCreateTunnelInstance(&node);
    require(tunnel != NULL, "current external-node ABI tunnel construction failed");
    lifecycle_node_fixture_snapshot_t snapshot;
    get_snapshot(&snapshot);
    require(snapshot.tunnel_state_offset == offsetof(tunnel_t, state),
            "external node and host disagree on tunnel state offset");
    tunnel_t owner    = {.node = &node, .lstate_size = kCpuLineCacheSize};
    tunnel_t observer = {
        .node = &node, .fnPauseU = observeForward, .fnInitU = observeInit, .fnFinishU = observeForward};
    tunnel_chain_t *chain = tunnelchainCreate(1);
    tunnelchainInsert(chain, &owner);
    tunnelchainInsert(chain, tunnel);
    tunnelchainInsert(chain, &observer);
    tunnelBind(&owner, tunnel);
    tunnelBind(tunnel, &observer);
    /* Reserve enough stateless successors to push the protocol area
     * beyond sizeof(line_t). The observer stops this particular path. */
    tunnel_t *unused[kCpuLineCacheSize / sizeof(void *)];
    for (size_t i = 0; i < ARRAY_SIZE(unused); ++i)
    {
        unused[i] = tunnelCreate(&node, 0, 0);
        require(unused[i] != NULL, "failed to create an unselected slot");
        tunnelBind(i == 0 ? &observer : unused[i - 1], unused[i]);
        tunnelchainInsert(chain, unused[i]);
    }
    uint32_t offset = 0;
    tunnelDefaultOnIndex(&owner, 0, &offset);
    tunnel->onIndex(tunnel, 1, &offset);
    tunnelDefaultOnIndex(&observer, 2, &offset);
    for (uint16_t i = 3; i < chain->tunnels.len; ++i)
        tunnelDefaultOnIndex(chain->tunnels.tuns[i], i, &offset);
    chain->contains_packet_node = true;
    tunnelchainFinalize(chain);
    const wid_t saved_workers       = GSTATE.workers_count;
    GSTATE.workers_count            = 1;
    test_worker_registry_t registry = {0};
    testWorkerRegistryInstallForDispatch(&registry);
    testWorkerBindWID(0);
    line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    require(is_alive(packet), "external node missed the worker packet line's chain hold");
    tunnelUpstreamPause(tunnel, packet);
    require(packet->watch_eof_while_paused, "external node could not forward a flow event");
    /* The header-only relay checks admission during host-managed cleanup.
     * Its packet role stays independent. */
    line_t *line = lineCreateForTunnel(&owner, 0);
    require(is_alive(line), "external node missed the idle creator's attachment");
    lineRef(line);
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 2 && lineGetWID(line) == 0,
            "taking the observer reference changed the owner or lost the creator reference");
    tunnelNextUpstreamInit(&owner, line);
    get_snapshot(&snapshot);
    require(line->slot_count == chain->tunnels.len && lineStateOffset(line->slot_count) > sizeof(line_t) &&
                snapshot.line_state_offset == lineStateOffset(chain->tunnels.len) + owner.lstate_size,
            "external node and host disagree on line state offset");
    require(line->watch_eof_while_paused && tunnelIsTransparentForLine(tunnel, line) &&
                lineTunnelIsAttached(line, &observer) && tunnelIsEnabledForLine(tunnel, packet),
            "external node could not settle its protocol on one normal line");
    line->watch_eof_while_paused = false;
    tunnelCloseFrom(&owner, line, NULL);
    require(line->watch_eof_while_paused && ! lineIsAlive(line) && ! is_alive(line) &&
                atomicLoadU32Relaxed(&line->allocation_refs) == 1,
            "external relay lost Finish or disagreed with the host about retirement and the remaining observer");
    lineUnref(line);
    packet->watch_eof_while_paused = false;
    tunnelUpstreamFinish(tunnel, packet);
    require(packet->watch_eof_while_paused && ! tunnelIsEnabledForLine(tunnel, packet) && is_alive(packet),
            "external relay failed to bypass and forward Finish on the worker packet line");
    tunnelchainDestroy(chain);
    for (size_t i = 0; i < ARRAY_SIZE(unused); ++i)
        tunnelDestroy(unused[i]);
    tunnel->prev  = NULL;
    tunnel->next  = NULL;
    tunnel->chain = NULL;
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&registry);
    GSTATE.workers_count = saved_workers;

    const ww_lifecycle_context_t context = {
        .scope        = kWwLifecycleProcessShutdown,
        .close_policy = kWwLifecycleCloseGraceful,
    };
    worker_stage_driver_t driver = {
        .tunnel  = tunnel,
        .context = &context,
    };
    condmutexInit(&driver.condition_mutex);
    condvarInit(&driver.condition);

#ifdef OS_WIN
    HANDLE thread = CreateThread(NULL, 0, workerStageThread, &driver, 0, NULL);
    require(thread != NULL, "failed to create lifecycle worker thread");
#else
    pthread_t thread;
    require(pthread_create(&thread, NULL, workerStageThread, &driver) == 0, "failed to create lifecycle worker thread");
#endif

    tunnel->onQuiesceRequest(tunnel, &context);
    driveWorkerStage(&driver, 1);
    tunnel->onQuiesceWait(tunnel, &context);
    driveWorkerStage(&driver, 2);
#ifdef OS_WIN
    require(WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0, "failed to join lifecycle worker thread");
    CloseHandle(thread);
#else
    require(pthread_join(thread, NULL) == 0, "failed to join lifecycle worker thread");
#endif
    tunnel->onStop(tunnel, &context);
    tunnel->onDestroy(tunnel, &context);

    get_snapshot(&snapshot);
    require(snapshot.count == kLifecycleNodeFixtureStageCount, "lifecycle fixture did not receive every stage");
    for (unsigned int i = 0; i < kLifecycleNodeFixtureStageCount; ++i)
    {
        require(snapshot.stages[i] == i + 1, "lifecycle stages ran out of order");
        require(snapshot.scopes[i] == kWwLifecycleProcessShutdown, "lifecycle scope was not propagated");
        require(snapshot.close_policies[i] == kWwLifecycleCloseGraceful, "lifecycle close policy was not propagated");
    }
    require(snapshot.worker_wids[0] == 7 && snapshot.worker_wids[1] == 7,
            "worker lifecycle stages received the wrong worker id");
    require(snapshot.thread_tokens[0] == snapshot.thread_tokens[2] &&
                snapshot.thread_tokens[0] == snapshot.thread_tokens[4] &&
                snapshot.thread_tokens[0] == snapshot.thread_tokens[5],
            "main lifecycle stages did not share one thread");
    require(snapshot.thread_tokens[1] == snapshot.thread_tokens[3] &&
                snapshot.thread_tokens[1] != snapshot.thread_tokens[0],
            "worker lifecycle stages did not run on one distinct owner thread");

    contvarDestroy(&driver.condition);
    condmutexDestroy(&driver.condition_mutex);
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
