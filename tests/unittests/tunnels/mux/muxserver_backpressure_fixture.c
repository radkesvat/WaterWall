/*
 * Covers: muxserver backpressure fixture; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxserver_tlsclient_close_backpressure_unit
 */
#include "MuxServer/structure.h"

#include "MuxCommon/mux_settings.h"
#include "mux_tls_close_backpressure_fixture.h"

enum
{
    kMxbServerCid = 53,
};

static mxb_fixture_t *mxbServerFixtureFromEndpoint(tunnel_t *endpoint)
{
    return *(mxb_fixture_t **) tunnelGetState(endpoint);
}

static void mxbServerParentPayload(tunnel_t *endpoint, line_t *parent, sbuf_t *buf)
{
    mxb_fixture_t *fixture = mxbServerFixtureFromEndpoint(endpoint);
    mxbObserveParent(fixture, parent, buf);
}

static void mxbServerParentFinish(tunnel_t *endpoint, line_t *parent)
{
    discard parent;
    ++mxbServerFixtureFromEndpoint(endpoint)->wire_finish_calls;
}

void mxbMuxServerCreate(mxb_fixture_t *fixture)
{
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    fixture->parent_peer = tunnelCreate(NULL, sizeof(mxb_fixture_t *), 0);
    mxbRequire(fixture->mux != NULL && fixture->parent_peer != NULL, "failed to create MuxServer composition tunnels");

    fixture->mux->fnPayloadU = muxserverTunnelUpStreamPayload;
    fixture->mux->fnFinU     = muxserverTunnelUpStreamFinish;
    fixture->mux->fnPauseD   = muxserverTunnelDownStreamPause;
    fixture->mux->fnResumeD  = muxserverTunnelDownStreamResume;

    *(mxb_fixture_t **) tunnelGetState(fixture->parent_peer) = fixture;
    fixture->parent_peer->fnPayloadD                         = mxbServerParentPayload;
    fixture->parent_peer->fnFinD                             = mxbServerParentFinish;
    tunnelBind(fixture->parent_peer, fixture->mux);

    muxserver_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->child_buffer_limit            = kMxbRetainedChargeLimit;
    ts->child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->parent_buffer_limit           = kMxbRetainedChargeLimit;
    ts->parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->detached_buffer_limit         = kMxbRetainedChargeLimit;
    ts->detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    ts->flow_control                  = fixture->credit ? kMuxCredit : kMuxReactive;
    if (fixture->credit)
    {
        ts->max_children                      = 16;
        ts->memory_fallback_max_live_children = 16;
        ts->initial_child_idle_timeout_ms     = kMuxDefaultInitialChildIdleTimeoutMs;
        ts->active_child_idle_timeout_ms      = kMuxDefaultActiveChildIdleTimeoutMs;
        fixture->mux->fnInitU                 = muxserverTunnelUpStreamInit;
    }
    bufferbudgetInit(&ts->worker_states[0].detached_registry.queue_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
}

void mxbMuxServerInitializeLines(mxb_fixture_t *fixture)
{
    muxserver_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
    muxserver_lstate_t *child_ls  = lineGetState(fixture->child, fixture->mux);
    muxserverLinestateInitialize(fixture->mux, parent_ls, fixture->parent, false, 0);
    muxserverLinestateInitialize(fixture->mux, child_ls, fixture->child, true, kMxbServerCid);
    muxserverJoinConnection(parent_ls, child_ls);
}

void mxbMuxServerFeedParent(mxb_fixture_t *fixture, bool include_close)
{
    muxserverTunnelUpStreamPayload(
        fixture->mux, fixture->parent, mxbMakeParentBatch(fixture, fixture->credit ? 1 : kMxbServerCid, include_close));
}

void mxbMuxServerFinishParent(mxb_fixture_t *fixture)
{
    muxserverTunnelUpStreamFinish(fixture->mux, fixture->parent);
}

bool mxbMuxServerChildIsPaused(const mxb_fixture_t *fixture)
{
    return ((muxserver_lstate_t *) lineGetState(fixture->child, fixture->mux))->paused;
}

bool mxbMuxServerChildIsPeerDraining(const mxb_fixture_t *fixture)
{
    muxserver_lstate_t *child = lineGetState(fixture->child, fixture->mux);
    if (fixture->credit)
        return child->parent && child->paused && child->child_flow.source_pause_notified;
    return child->close_state == kMuxServerChildClosePeerDraining;
}

bool mxbMuxServerChildIsParentGoneDraining(const mxb_fixture_t *fixture)
{
    return ((muxserver_lstate_t *) lineGetState(fixture->child, fixture->mux))->close_state ==
           kMuxServerChildCloseParentGoneDraining;
}

bool mxbMuxServerChildHasNoParent(const mxb_fixture_t *fixture)
{
    return ((muxserver_lstate_t *) lineGetState(fixture->child, fixture->mux))->parent == NULL;
}

size_t mxbMuxServerChildQueuedBytes(const mxb_fixture_t *fixture)
{
    muxserver_lstate_t *child_ls = lineGetState(fixture->child, fixture->mux);
    return bufferqueueGetLength(&child_ls->pending_child_data);
}

size_t mxbMuxServerChildQueueCharge(const mxb_fixture_t *fixture)
{
    muxserver_lstate_t *child_ls = lineGetState(fixture->child, fixture->mux);
    return bufferqueueGetCharge(&child_ls->pending_child_data);
}

size_t mxbMuxServerParentQueueCharge(const mxb_fixture_t *fixture)
{
    muxserver_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
    return bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge;
}

uint32_t mxbMuxServerDetachedChildren(const mxb_fixture_t *fixture)
{
    return ((muxserver_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].detached_registry.count;
}

size_t mxbMuxServerDetachedCharge(const mxb_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    return bufferbudgetGetUsage(&ts->worker_states[0].detached_registry.queue_budget).charge;
}

bool mxbMuxServerDetachedHeadIsChild(const mxb_fixture_t *fixture)
{
    muxserver_detached_registry_t *registry =
        &((muxserver_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].detached_registry;
    return registry->head == lineGetState(fixture->child, fixture->mux);
}

void mxbMuxServerDestroy(mxb_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    mxbRequire(ts->worker_states[0].detached_registry.head == NULL &&
                   ts->worker_states[0].detached_registry.count == 0 &&
                   bufferbudgetGetUsage(&ts->worker_states[0].detached_registry.queue_budget).charge == 0,
               "MuxServer composition teardown retained detached registry state");

    if (fixture->parent != NULL)
    {
        mxbRequire(lineIsAlive(fixture->parent), "MuxServer composition retained a dead borrowed parent pointer");
        muxserver_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
        if (parent_ls->l != NULL)
        {
            mxbRequire(parent_ls->children_count == 0, "MuxServer composition parent retained a child at teardown");
            if (fixture->credit)
            {
                mxbRequire(muxCreditCount(parent_ls->parent_state->credit) == 0, "peer DONE did not reclaim the slot");
                tunnelNextUpStreamFinish(fixture->parent_peer, fixture->parent);
                mxbRequire(mxbLineStateIsZero(fixture->parent, fixture->mux), "MuxServer did not retire the parent");
            }
            else
                muxserverLinestateDestroy(fixture->mux, parent_ls);
        }
        lineDestroy(fixture->parent);
        fixture->parent = NULL;
    }

    if (fixture->credit)
        muxserverTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    tunnelDestroy(fixture->parent_peer);
    tunnelDestroy(fixture->mux);
    fixture->parent_peer = NULL;
    fixture->mux         = NULL;
}
