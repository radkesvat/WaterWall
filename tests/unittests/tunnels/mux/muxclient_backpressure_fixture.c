/*
 * Covers: muxclient backpressure fixture; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxclient_tlsserver_close_backpressure_unit
 */
#include "MuxClient/structure.h"

#include "MuxCommon/mux_settings.h"
#include "mux_tls_close_backpressure_fixture.h"

enum
{
    kMxbClientCid = 41,
};

static mxb_fixture_t *mxbClientFixtureFromEndpoint(tunnel_t *endpoint)
{
    return *(mxb_fixture_t **) tunnelGetState(endpoint);
}

static void mxbClientParentPayload(tunnel_t *endpoint, line_t *parent, sbuf_t *buf)
{
    mxb_fixture_t *fixture = mxbClientFixtureFromEndpoint(endpoint);
    mxbObserveParent(fixture, parent, buf);
}

static void mxbClientParentFinish(tunnel_t *endpoint, line_t *parent)
{
    discard parent;
    ++mxbClientFixtureFromEndpoint(endpoint)->wire_finish_calls;
}

void mxbMuxClientCreate(mxb_fixture_t *fixture)
{
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxclient_tstate_t) + sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));
    fixture->parent_peer = tunnelCreate(NULL, sizeof(mxb_fixture_t *), 0);
    mxbRequire(fixture->mux != NULL && fixture->parent_peer != NULL, "failed to create MuxClient composition tunnels");

    fixture->mux->fnPayloadD = muxclientTunnelDownStreamPayload;
    fixture->mux->fnFinD     = muxclientTunnelDownStreamFinish;
    fixture->mux->fnPauseU   = muxclientTunnelUpStreamPause;
    fixture->mux->fnResumeU  = muxclientTunnelUpStreamResume;

    *(mxb_fixture_t **) tunnelGetState(fixture->parent_peer) = fixture;
    fixture->parent_peer->fnPayloadU                         = mxbClientParentPayload;
    fixture->parent_peer->fnFinU                             = mxbClientParentFinish;
    tunnelBind(fixture->mux, fixture->parent_peer);

    muxclient_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->concurrency_mode              = kConcurrencyModeCounter;
    ts->concurrency_capacity          = UINT32_MAX;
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
        ts->max_children         = 16;
        fixture->mux->fnInitU    = muxclientTunnelUpStreamInit;
        fixture->mux->fnPayloadU = muxclientTunnelUpStreamPayload;
    }
    bufferbudgetInit(&ts->worker_states[0].detached_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_loss_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
}

void mxbMuxClientInitializeLines(mxb_fixture_t *fixture)
{
    muxclient_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
    muxclient_lstate_t *child_ls  = lineGetState(fixture->child, fixture->mux);
    muxclientLinestateInitialize(fixture->mux, parent_ls, fixture->parent, false, 0);
    muxclientRegisterParent(tunnelGetState(fixture->mux), parent_ls);
    muxclientLinestateInitialize(fixture->mux, child_ls, fixture->child, true, kMxbClientCid);
    child_ls->open_frame_submitted = true;
    muxclientJoinConnection(parent_ls, child_ls);
    ((muxclient_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].unsatisfied_line = fixture->parent;
}

void mxbMuxClientFeedParent(mxb_fixture_t *fixture, bool include_close)
{
    muxclientTunnelDownStreamPayload(
        fixture->mux, fixture->parent, mxbMakeParentBatch(fixture, fixture->credit ? 1 : kMxbClientCid, include_close));
}

void mxbMuxClientFinishParent(mxb_fixture_t *fixture)
{
    muxclientTunnelDownStreamFinish(fixture->mux, fixture->parent);
}

bool mxbMuxClientChildIsPaused(const mxb_fixture_t *fixture)
{
    return ((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->paused;
}

bool mxbMuxClientChildIsPeerDraining(const mxb_fixture_t *fixture)
{
    muxclient_lstate_t *child = lineGetState(fixture->child, fixture->mux);
    if (fixture->credit)
        return child->parent && child->paused && child->child_flow.source_pause_notified;
    return child->close_state == kMuxClientChildClosePeerDraining;
}

bool mxbMuxClientChildIsParentGoneDraining(const mxb_fixture_t *fixture)
{
    return ((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->close_state ==
           kMuxClientChildCloseParentGoneDraining;
}

bool mxbMuxClientChildHasNoParent(const mxb_fixture_t *fixture)
{
    return ((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->parent == NULL;
}

size_t mxbMuxClientChildQueuedBytes(const mxb_fixture_t *fixture)
{
    muxclient_lstate_t *child_ls = lineGetState(fixture->child, fixture->mux);
    return bufferqueueGetLength(&child_ls->pending_child_data);
}

size_t mxbMuxClientChildQueueCharge(const mxb_fixture_t *fixture)
{
    return bufferqueueGetCharge(
        &((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->pending_child_data);
}

size_t mxbMuxClientParentQueueCharge(const mxb_fixture_t *fixture)
{
    muxclient_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
    return bufferbudgetGetUsage(&parent_ls->parent_state->child_queue_budget).charge;
}

uint32_t mxbMuxClientDetachedChildren(const mxb_fixture_t *fixture)
{
    return ((muxclient_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].detached_child_count;
}

size_t mxbMuxClientDetachedCharge(const mxb_fixture_t *fixture)
{
    return bufferbudgetGetUsage(
               &((muxclient_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].detached_queue_budget)
        .charge;
}

void mxbMuxClientDestroy(mxb_fixture_t *fixture)
{
    muxclient_tstate_t *ts = tunnelGetState(fixture->mux);
    mxbRequire(ts->worker_states[0].detached_child_count == 0 &&
                   bufferbudgetGetUsage(&ts->worker_states[0].detached_queue_budget).charge == 0,
               "MuxClient composition teardown retained detached accounting");

    if (fixture->parent != NULL)
    {
        mxbRequire(lineIsAlive(fixture->parent), "MuxClient composition retained a dead parent pointer");
        muxclient_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
        if (fixture->credit)
        {
            mxbRequire(muxCreditCount(parent_ls->parent_state->credit) == 0, "peer DONE did not reclaim the slot");
            tunnelPrevDownStreamFinish(fixture->parent_peer, fixture->parent);
            mxbRequire(! lineIsAlive(fixture->parent), "MuxClient did not retire the parent");
            lineUnref(fixture->parent);
        }
        else
        {
            if (parent_ls->l != NULL)
            {
                mxbRequire(parent_ls->children_count == 0, "MuxClient composition parent retained a child at teardown");
                muxclientUnregisterParent(tunnelGetState(fixture->mux), parent_ls);
                muxclientLinestateDestroy(parent_ls);
            }
            lineDestroy(fixture->parent);
        }
        fixture->parent = NULL;
    }

    if (fixture->credit)
        muxclientTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    tunnelDestroy(fixture->parent_peer);
    tunnelDestroy(fixture->mux);
    fixture->parent_peer = NULL;
    fixture->mux         = NULL;
}
