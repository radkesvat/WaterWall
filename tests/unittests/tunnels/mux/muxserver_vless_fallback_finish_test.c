/*
 * Covers: muxserver vless fallback finish; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseCloseChildKeepsParent, caseParentLossSweepsChild, caseBlockedFallback
 * CTest: waterwall.muxserver_vless_fallback_finish_unit
 */
#define kTunnelStateSize kMuxServerTestTunnelStateSize
#define kLineStateSize   kMuxServerTestLineStateSize
#include "MuxServer/structure.h"
#undef kTunnelStateSize
#undef kLineStateSize

#include "VlessServer/internal.h"

#include "fixtures/payload_gate.h"
#include "fixtures/protocols/fallback_finish_lifetime_fixture.h"
#include "muxserver_fixture.h"
#include "net/tunnel_progress.h"

enum
{
    kTestLargeBufferSize = 64 * 1024,
    kTestChildCid        = 19
};

typedef struct muxserver_vless_fixture_s
{
    twf_worker_env_t          env;
    tunnel_chain_t           *chain;
    twf_trace_t               trace;
    fallback_finish_fixture_t fallback;
    tunnel_t                 *prev;
    tunnel_t                 *mux;
    tunnel_t                 *vless;
    line_t                   *parent;
    line_t                   *child;
} muxserver_vless_fixture_t;

static void requireVlessStateZero(fallback_finish_fixture_t *fallback, line_t *line)
{
    twfRequireLineStateZeroed(line, fallback->node, "VlessServer state survived MuxServer child close");
}

static void configureMux(muxserver_vless_fixture_t *fixture)
{
    muxserver_tstate_t *ts                = tunnelGetState(fixture->mux);
    ts->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->limits.max_children = ts->max_live_children = 1024;
    ts->memory_high_watermark_percent        = 85;
    ts->memory_low_watermark_percent         = 75;
    ts->memory_fallback_max_live_children = 1024;
    ts->initial_child_idle_timeout_ms     = 60000;
    ts->active_child_idle_timeout_ms      = 60000;
    ts->workers_count                     = 1;
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
}

static void fixtureSetup(muxserver_vless_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, kMuxFrameLength * 2);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    fixture->vless = tunnelCreate(NULL, sizeof(vlessserver_tstate_t), sizeof(vlessserver_lstate_t));
    twfRequire(fixture->mux != NULL && fixture->vless != NULL, "failed to create the MuxServer/VlessServer fixture");

    tunnelBind(fixture->prev, fixture->mux);
    tunnelBind(fixture->mux, fixture->vless);
    configureMux(fixture);
    muxserverTestBind(fixture->mux);
    fixture->vless->fnInitU    = vlessserverTunnelUpstreamInit;
    fixture->vless->onLineCleanup = vlessserverCleanup;
    fixture->vless->fnPayloadU = vlessserverTunnelUpstreamPayload;
    fixture->vless->fnFinishU     = vlessserverTunnelUpstreamFinish;
    fixture->vless->fnFinishD               = vlessserverTunnelDownstreamFinish;
    fixture->vless->onRetryUpstream         = vlessserverFallbackTask;
    fixture->vless->onProtocolProgress      = vlessserverProgress;
    fixture->vless->required_input_upstream = kVlessMaxRequestLen;

    fixture->fallback.node = fixture->vless;
    fallbackFinishCreateBranch(&fixture->fallback);
    tunnelBindDown(fixture->vless, fixture->fallback.fallback);

    vlessserver_tstate_t *vless_ts                   = tunnelGetState(fixture->vless);
    vless_ts->fallback_tunnel                        = fixture->fallback.fallback;
    vless_ts->fallback_replay_config.delay_ms        = 7;
    vless_ts->fallback_replay_config.jitter_ms       = 0;

    fallbackFinishResetScheduledTask();
    fixture->chain = twfChainCreate(
        (tunnel_t *[]) {fixture->prev, fixture->mux, fixture->vless, fixture->fallback.fallback}, 4, false);
    fixture->parent = twfObservedLine(fixture->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->parent), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->prev, fixture->parent);
    sbuf_t *open = muxControlFrame(fixture->mux, fixture->parent, kTestChildCid, kMuxFlagOpen, false);
    tunnelNextUpstreamPayload(fixture->prev, fixture->parent, open);
    muxTestSettle();
    muxserver_lstate_t *child = muxFindChildByConnectionId(lineGetState(fixture->parent, fixture->mux), kTestChildCid);
    twfRequire(child && lineCanStartWork(child->l, fixture->vless), "service Init failed");
    fixture->child = child->l;
    lineRef(fixture->child);
}

static void queueFallbackFifo(muxserver_vless_fixture_t *fixture)
{
    /* The short first frame selects fallback in the actual VLESS parser. */
    const char *parts[] = {"first", "-second"};
    for (unsigned i = 0; i < ARRAY_SIZE(parts); ++i)
    {
        sbuf_t *frame = fallbackFinishMakePayload(fixture->env.pool, parts[i]);
        muxMakeMuxFrame(frame, kTestChildCid, kMuxFlagData);
        tunnelNextUpstreamPayload(fixture->prev, fixture->parent, frame);
    }
    twfRequire(fixture->fallback.init_calls == 1 && fixture->fallback.payload_calls == 0,
               "fallback did not retain both frames for delayed replay");
    twfRequire(g_fallback_finish_task.pending, "VlessServer did not retain its delayed fallback task");
}

static void requireChildResourcesReleased(muxserver_vless_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->live_children_count), 0, "MuxServer did not release the child reservation");
    local_idle_table_t *table = ts->worker_states[0].child_idle_table;
    twfRequireEqualU32(table == NULL ? 0 : (uint32_t) localidletableGetItemCount(table),
                       0,
                       "MuxServer did not release the child idle item");
}

static void fixtureTeardown(muxserver_vless_fixture_t *fixture)
{
    if (lineCanStartWork(fixture->parent, fixture->prev))
        tunnelCloseFrom(fixture->prev, fixture->parent);
    muxserverTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    twfRequire(fixture->fallback.finish_calls == 1 && fixture->fallback.payload_calls == 1,
               "a late replay task duplicated a completed fallback");
    requireVlessStateZero(&fixture->fallback, fixture->child);
    twfReleaseObservedLine(fixture->child);
    twfReleaseObservedLine(fixture->parent);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->fallback.fallback);
    tunnelDestroy(fixture->vless);
    tunnelDestroy(fixture->mux);
    tunnelDestroy(fixture->prev);
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseCloseChildKeepsParent(void)
{
    twfSetCase("MuxServer child close settles VlessServer fallback before destruction");

    muxserver_vless_fixture_t fixture;
    fixtureSetup(&fixture);
    queueFallbackFifo(&fixture);

    muxserver_lstate_t *parent_ls = lineGetState(fixture.parent, fixture.mux);
    tunnelCloseFrom(fixture.mux, fixture.child);

    twfRequire(! lineIsAlive(fixture.child), "MuxServer returned with its owned child line alive");
    twfRequireLineStateZeroed(fixture.child, fixture.mux, "MuxServer child state survived close");
    twfRequireLineStateZeroed(fixture.child, fixture.vless, "VlessServer child state survived close");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "fallback did not receive one coalesced payload");
    twfRequireEqualText((const char *) fixture.fallback.received, "first-second", "fallback FIFO order changed");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "fallback did not receive one Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "MuxServer did not emit its child Close frame exactly once");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "VlessServer reflected Finish toward the MuxServer parent");
    twfRequire(parent_ls->child_next == NULL && parent_ls->children_count == 0,
               "MuxServer retained the closed child in its parent state");
    requireChildResourcesReleased(&fixture);

    fallbackFinishDriveDelayedTask();
    fixtureTeardown(&fixture);
}

static void caseParentLossSweepsChild(void)
{
    twfSetCase("MuxServer parent loss settles VlessServer fallback before child destruction");

    muxserver_vless_fixture_t fixture;
    fixtureSetup(&fixture);
    queueFallbackFifo(&fixture);

    tunnelCloseFrom(fixture.prev, fixture.parent);

    twfRequire(! lineIsAlive(fixture.child), "parent-loss sweep returned with its owned child line alive");
    twfRequireLineStateZeroed(fixture.child, fixture.mux, "parent-loss sweep retained MuxServer child state");
    twfRequireLineStateZeroed(fixture.child, fixture.vless, "parent-loss sweep retained VlessServer child state");
    twfRequireLineStateZeroed(fixture.parent, fixture.mux, "parent-loss sweep retained MuxServer parent state");
    twfRequireEqualU32(fixture.fallback.payload_calls, 1, "parent-loss sweep did not flush pending fallback bytes");
    twfRequireEqualText(
        (const char *) fixture.fallback.received, "first-second", "parent-loss fallback FIFO order changed");
    twfRequireEqualU32(fixture.fallback.finish_calls, 1, "parent-loss sweep did not finish fallback exactly once");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "parent-loss sweep reflected Finish toward the sender");
    requireChildResourcesReleased(&fixture);

    fallbackFinishDriveDelayedTask();
    fixtureTeardown(&fixture);
}

static void caseBlockedFallback(bool lose_parent)
{
    twfSetCase(lose_parent ? "MuxServer carrier loss preserves a gated VLESS fallback batch"
                           : "MuxServer peer Close preserves a gated VLESS fallback batch");
    muxserver_vless_fixture_t fixture;
    fixtureSetup(&fixture);
    queueFallbackFifo(&fixture);
    tunnel_t *branch = fixture.fallback.fallback;
    line_t   *child  = fixture.child;
    // The branch pauses the peer before the final handoff.
    uint8_t pause[kMuxFrameLength];
    fixture.trace.capture          = pause;
    fixture.trace.capture_capacity = sizeof(pause);
    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, branch, child, true);
    twfRequire(fixture.trace.capture_len == sizeof(pause) && pause[3] == kMuxFlagFlowPause,
               "the fallback hold failed to pause its peer");
    fixture.trace.capture = NULL;
    if (lose_parent)
        tunnelCloseFrom(fixture.prev, fixture.parent);
    else
    {
        sbuf_t *close_frame = muxControlFrame(fixture.mux, fixture.parent, kTestChildCid, kMuxFlagClose, false);
        tunnelNextUpstreamPayload(fixture.prev, fixture.parent, close_frame);
    }
    muxTestSettle();
    const buffer_budget_cost_t usage = lineQueuedCost(child, true);
    twfRequire(lineIsAlive(fixture.parent) != lose_parent && fixture.trace.prev_payload == 1 &&
                   ! fixture.trace.prev_finish && lineIsAlive(child) && child->close_item &&
                   ! lineTunnelIsAttached(child, fixture.mux) && ! lineTunnelIsAttached(child, fixture.vless) &&
                   linePayloadParked(child, true) && tunnelReceiverPayloadPending(branch, child, true) &&
                   usage.bytes == strlen("first-second") && usage.charge > usage.bytes &&
                   lineQueuedPayloadCount(child, true) == 1 && ! tunnelDispatchHasRunnableEntries(child),
               "Mux or VLESS lost the parked terminal transcript or reflected Close");
    /* The fallback worker task still holds the live allocation. Its VLESS
     * slot is gone, so the task must cancel without consuming the batch. */
    fallbackFinishDriveDelayedTask();
    twfRequire(! fixture.fallback.payload_calls && ! fixture.fallback.finish_calls &&
                   lineQueuedCost(child, true).charge == usage.charge,
               "late fallback timer reentered the retired VLESS slot");
    twfReleasePayload(&gate);
    muxTestSettle();
    twfRequire(! lineIsAlive(child) && ! child->aborting && ! lineQueuedCost(child, true).charge &&
                   fixture.fallback.payload_calls == 1 && fixture.fallback.finish_calls == 1 &&
                   fixture.trace.prev_payload == 1 && ! fixture.trace.prev_finish,
               "fallback did not finish once after unblocking");
    twfRequireEqualText((const char *) fixture.fallback.received, "first-second", "reordered terminal transcript");
    requireChildResourcesReleased(&fixture);
    fixtureTeardown(&fixture);
}

int main(void)
{
    caseCloseChildKeepsParent();
    caseParentLossSweepsChild();
    caseBlockedFallback(false);
    caseBlockedFallback(true);

    printf("muxserver_vless_fallback_finish_test: all cases passed\n");
    return 0;
}
