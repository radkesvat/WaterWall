/*
 * Covers: header-only terminal node loaded by legacy_node_compatibility_test.c.
 * Setup: The host drives flow and lifecycle callbacks. The module uses
 * inline line queries and test-provided host operations on opaque input.
 * CTest: waterwall.external_node_abi_v3_unit
 */
#include "lifecycle_node_abi_fixture.h"

#include "net/line.h"
#include "node_builder/node_library.h"
#include "objects/node.h"

#ifdef OS_WIN
#include <malloc.h>
#include <windows.h>
#define FIXTURE_EXPORT __declspec(dllexport)
#else
#include <pthread.h>
#define FIXTURE_EXPORT __attribute__((visibility("default")))
#endif

enum lifecycle_fixture_stage_e
{
    kLifecycleFixtureQuiesceRequest = 1,
    kLifecycleFixtureWorkerQuiesce,
    kLifecycleFixtureQuiesceWait,
    kLifecycleFixtureWorkerStop,
    kLifecycleFixtureStop,
    kLifecycleFixtureDestroy,
};

static lifecycle_node_fixture_snapshot_t snapshot;
static lifecycle_node_fixture_host_t     host;

FIXTURE_EXPORT uint32_t waterwallNodeLifecycleAbiVersion(void);
FIXTURE_EXPORT node_t   nodeGet(void);
FIXTURE_EXPORT void     lifecycleNodeFixtureReset(void);
FIXTURE_EXPORT void     lifecycleNodeFixtureSetHost(lifecycle_node_fixture_host_t services);
FIXTURE_EXPORT void     lifecycleNodeFixtureGetSnapshot(lifecycle_node_fixture_snapshot_t *result);
FIXTURE_EXPORT bool     lifecycleNodeFixtureLineIsAlive(const line_t *line);

static uintptr_t currentThreadToken(void)
{
#ifdef OS_WIN
    return (uintptr_t) GetCurrentThreadId();
#else
    pthread_t    id        = pthread_self();
    uintptr_t    token     = 0;
    const size_t copy_size = sizeof(id) < sizeof(token) ? sizeof(id) : sizeof(token);
    memcpy(&token, &id, copy_size);
    return token;
#endif
}

static void recordStage(unsigned int stage, const ww_lifecycle_context_t *context)
{
    const unsigned int index = snapshot.count++;
    if (index >= kLifecycleNodeFixtureStageCount)
    {
        return;
    }
    snapshot.stages[index]         = stage;
    snapshot.scopes[index]         = context->scope;
    snapshot.close_policies[index] = context->close_policy;
    snapshot.thread_tokens[index]  = currentThreadToken();
}

static void fixtureFlow(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void fixtureInit(tunnel_t *t, line_t *line)
{
    if (line->is_packet_line)
        return;
    ++snapshot.normal_inits;
    snapshot.line_state_offset = (size_t) ((uintptr_t) lineGetState(line, t) - (uintptr_t) line);
    snapshot.init_admitted = lineTunnelIsAttached(line, t) && lineCanStartWork(line, t) && ! lineHasCloseDeadline(line);
}

static void fixturePacketPause(tunnel_t *t, line_t *line)
{
    if (! line->is_packet_line || ! lineCanStartWork(line, t))
        snapshot.invalid_progress = true;
    ++snapshot.packet_pauses;
}

static void fixturePacketResume(tunnel_t *t, line_t *line)
{
    if (! line->is_packet_line || ! lineCanStartWork(line, t))
        snapshot.invalid_progress = true;
    ++snapshot.packet_resumes;
}

static bool fixtureActiveSlot(tunnel_t *t, line_t *line)
{
    return ! line->is_packet_line && lineCanStartWork(line, t) &&
           (uintptr_t) lineGetState(line, t) - (uintptr_t) line == snapshot.line_state_offset;
}

static void fixtureProduce(tunnel_t *t, line_t *line)
{
    if (! fixtureActiveSlot(t, line))
        snapshot.invalid_progress = true;
    ++snapshot.producer_wakes;
}

static void fixtureProtocolProgress(tunnel_t *t, line_t *line)
{
    if (! fixtureActiveSlot(t, line))
        snapshot.invalid_progress = true;
    ++snapshot.protocol_wakes;
}

static bool fixtureRetiring(tunnel_t *t, line_t *line)
{
    return lineIsAlive(line) && lineTunnelIsAttached(line, t) && tunnelIsEnabledForLine(t, line) &&
           ! lineCanStartWork(line, t);
}

static void fixtureFinish(tunnel_t *t, line_t *line)
{
    if (line->is_packet_line)
    {
        // This terminal has no producer or next hop. The chain keeps the packet line.
        ++snapshot.packet_finishes;
        return;
    }
    ++snapshot.normal_finishes;
    snapshot.finish_retiring = fixtureRetiring(t, line) && lineHasCloseDeadline(line);
}

static void fixtureCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    snapshot.cleanup_retiring = fixtureRetiring(t, line);
    if (reason == kLineCleanupAbort)
        ++snapshot.abort_cleanups;
    else if (reason == kLineCleanupNormal)
        ++snapshot.normal_cleanups;
}

static input_result_t fixturePayload(tunnel_t *t, line_t *line, input_t *input)
{
    const bool stream  = host.stream(input) != NULL;
    sbuf_t    *payload = host.take(input);
    if (! lineCanStartWork(line, t) || stream == line->is_packet_line ||
        sbufGetRecalculateChecksum(payload) != line->is_packet_line || sbufGetLength(payload) != 0)
        snapshot.invalid_progress = true;
    if (stream)
        ++snapshot.stream_payloads;
    else
        ++snapshot.packet_payloads;
    host.destroy(payload);
    return kInputReady;
}

static void fixtureStatus(tunnel_t *t)
{
    discard t;
}

static void fixtureQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard t;
    recordStage(kLifecycleFixtureQuiesceRequest, context);
}

static void fixtureWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard t;
    snapshot.worker_wids[0] = wid;
    recordStage(kLifecycleFixtureWorkerQuiesce, context);
}

static void fixtureQuiesceWait(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard t;
    recordStage(kLifecycleFixtureQuiesceWait, context);
}

static void fixtureWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard t;
    snapshot.worker_wids[1] = wid;
    recordStage(kLifecycleFixtureWorkerStop, context);
}

static void fixtureStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard t;
    recordStage(kLifecycleFixtureStop, context);
}

static void fixtureDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    recordStage(kLifecycleFixtureDestroy, context);
#ifdef OS_WIN
    _aligned_free(t);
#else
    free(t);
#endif
}

static tunnel_t *fixtureCreate(node_t *node)
{
    snapshot.tunnel_state_offset = offsetof(tunnel_t, state);
    snapshot.worker_size         = sizeof(worker_t);
    snapshot.worker_wid_offset   = offsetof(worker_t, wid);
    const size_t allocation_size = snapshot.tunnel_state_offset + kCpuLineCacheSize;
#ifdef OS_WIN
    tunnel_t *t = _aligned_malloc(allocation_size, kCpuLineCacheSize);
#else
    tunnel_t *t = aligned_alloc(kCpuLineCacheSize, allocation_size);
#endif
    if (t == NULL)
    {
        return NULL;
    }
    memset(t, 0, allocation_size);

    t->lstate_size      = kTunnelLineStateAlignment;
    t->required_input_upstream = 19;
    t->onLineCleanup    = fixtureCleanup;
    t->fnInitU          = fixtureInit;
    t->fnInitD          = fixtureFlow;
    t->fnPayloadU       = fixturePayload;
    t->fnPayloadD       = fixturePayload;
    t->fnEstU           = fixtureFlow;
    t->fnEstD           = fixtureFlow;
    t->fnFinishU        = fixtureFinish;
    t->fnFinishD        = fixtureFlow;
    t->fnPacketPauseU   = fixturePacketPause;
    t->fnPacketPauseD   = fixtureFlow;
    t->fnPacketResumeU  = fixturePacketResume;
    t->fnPacketResumeD  = fixtureFlow;
    t->onPrepare        = fixtureStatus;
    t->onStart          = fixtureStatus;
    t->onQuiesceRequest = fixtureQuiesceRequest;
    t->onWorkerQuiesce  = fixtureWorkerQuiesce;
    t->onQuiesceWait    = fixtureQuiesceWait;
    t->onWorkerStop     = fixtureWorkerStop;
    t->onStop           = fixtureStop;
    t->onDestroy        = fixtureDestroy;
    t->node             = node;

    // Upstream pressure controls this terminal's downstream producer.
    // Worker packet lines retain the explicit upstream handlers.
    t->onRetryDownstream = fixtureProduce;
    t->onProtocolProgress = fixtureProtocolProgress;
    return t;
}

FIXTURE_EXPORT uint32_t waterwallNodeLifecycleAbiVersion(void)
{
    return WW_EXTERNAL_NODE_ABI_VERSION;
}

/* This query must work from the public headers alone, outside a callback. */
FIXTURE_EXPORT bool lifecycleNodeFixtureLineIsAlive(const line_t *line)
{
    return lineIsAlive(line);
}

FIXTURE_EXPORT node_t nodeGet(void)
{
    char *type = host.allocate(sizeof("LifecycleV2Fixture"));
    if (type != NULL)
    {
        memcpy(type, "LifecycleV2Fixture", sizeof("LifecycleV2Fixture"));
    }
    return (node_t) {
        .type                  = type,
        .flags                 = kNodeFlagChainEnd | kNodeFlagPreferLargeTcpBuffers,
        .required_padding_left = 0,
        .createHandle          = fixtureCreate,
        .layer_group           = kNodeLayerAnything,
        .layer_group_prev_node = kNodeLayer3 | kNodeLayer4Stream,
        .layer_group_next_node = kNodeLayerNone,
    };
}

FIXTURE_EXPORT void lifecycleNodeFixtureReset(void)
{
    memset(&snapshot, 0, sizeof(snapshot));
}

FIXTURE_EXPORT void lifecycleNodeFixtureSetHost(lifecycle_node_fixture_host_t services)
{
    host = services;
}

FIXTURE_EXPORT void lifecycleNodeFixtureGetSnapshot(lifecycle_node_fixture_snapshot_t *result)
{
    *result = snapshot;
}
