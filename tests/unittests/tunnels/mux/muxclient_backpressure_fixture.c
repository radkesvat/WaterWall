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
#include "net/tunnel_flow_advanced.h"

#include "MuxCommon/mux_settings.h"
#include "mux_tls_close_backpressure_fixture.h"
#include "muxclient_fixture.h"

static mxb_fixture_t *mxbClientFixtureFromEndpoint(tunnel_t *endpoint)
{
    return *(mxb_fixture_t **) tunnelGetState(endpoint);
}

static input_result_t mxbClientParentPayload(tunnel_t *endpoint, line_t *parent, input_t *input)
{
    sbuf_t        *buf     = inputTake(input);
    mxb_fixture_t *fixture = mxbClientFixtureFromEndpoint(endpoint);
    mxbObserveParent(fixture, parent, buf);
    return kInputReady;
}

static void mxbClientParentFinish(tunnel_t *endpoint, line_t *parent)
{
    discard endpoint;
    discard parent;
    mxbRequire(false, "unexpected parent Finish during child drain");
}

void mxbMuxClientCreate(mxb_fixture_t *fixture)
{
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxclient_tstate_t) + sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));
    fixture->parent_peer = tunnelCreate(NULL, sizeof(mxb_fixture_t *), 0);
    mxbRequire(fixture->mux != NULL && fixture->parent_peer != NULL, "failed to create MuxClient composition tunnels");

    *(mxb_fixture_t **) tunnelGetState(fixture->parent_peer) = fixture;
    fixture->parent_peer->fnPayloadU                         = mxbClientParentPayload;
    fixture->parent_peer->fnFinishU                          = mxbClientParentFinish;
    tunnelBind(fixture->mux, fixture->parent_peer);

    muxclient_tstate_t *ts            = tunnelGetState(fixture->mux);
    ts->concurrency_mode              = kConcurrencyModeCounter;
    ts->concurrency_capacity          = UINT32_MAX;
    ts->limits.child_buffer_limit            = kMxbRetainedChargeLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMxbRetainedChargeLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMxbRetainedChargeLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    ts->flow_control                  = fixture->credit ? kMuxCredit : kMuxReactive;
    ts->limits.max_children                  = 16;
    muxclientTestBind(fixture->mux);
    bufferbudgetInit(&ts->worker_states[0].detached_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    bufferbudgetInit(&ts->worker_states[0].pending_loss_queue_budget,
                     (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
}

void mxbMuxClientFeedParent(mxb_fixture_t *fixture, bool include_close)
{
    tunnelPrevDownstreamPayload(fixture->parent_peer, fixture->parent, mxbMakeParentBatch(fixture, 1, include_close));
}

void mxbMuxClientFinishParent(mxb_fixture_t *fixture)
{
    tunnelCloseFrom(fixture->parent_peer, fixture->parent);
    mxbRunContinuations();
}

bool mxbMuxClientChildIsPaused(const mxb_fixture_t *fixture)
{
    return tunnelConsumerPaused(fixture->mux, fixture->child, false);
}

bool mxbMuxClientChildIsPeerDraining(const mxb_fixture_t *fixture)
{
    muxclient_lstate_t *child = lineGetState(fixture->child, fixture->mux);
    if (fixture->credit)
        return child->parent && mxbMuxClientChildIsPaused(fixture) &&
               tunnelConsumerPaused(fixture->tls, fixture->child, fixture->client);
    return ! lineTunnelIsAttached(fixture->child, fixture->mux) && fixture->child->close_deadline_ms;
}

bool mxbMuxClientChildIsParentGoneDraining(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return ! lineTunnelIsAttached(fixture->child, fixture->mux) && fixture->child->close_deadline_ms;
    return ((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->close_state ==
           kMuxChildCloseParentGoneDraining;
}

bool mxbMuxClientChildHasNoParent(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return ! lineTunnelIsAttached(fixture->child, fixture->mux);
    return ((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->parent == NULL;
}

size_t mxbMuxClientChildQueuedBytes(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return lineQueuedCost(fixture->child, false).bytes;
    muxclient_lstate_t *child_ls = lineGetState(fixture->child, fixture->mux);
    return bufferqueueGetLength(&child_ls->packed);
}

size_t mxbMuxClientChildQueueCharge(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return lineQueuedCost(fixture->child, false).charge;
    return bufferqueueGetCharge(&((muxclient_lstate_t *) lineGetState(fixture->child, fixture->mux))->packed);
}

size_t mxbMuxClientParentQueueCharge(const mxb_fixture_t *fixture)
{
    muxclient_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
    return muxChildQueueUsage(parent_ls->parent_state).charge;
}

uint32_t mxbMuxClientDetachedChildren(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return ((muxclient_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].reactive.detached_count;
    return ((muxclient_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].detached_child_count;
}

size_t mxbMuxClientDetachedCharge(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return bufferbudgetGetUsage(
                   &((muxclient_tstate_t *) tunnelGetState(fixture->mux))->worker_states[0].reactive.detached)
            .charge;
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

    if (fixture->parent)
    {
        muxclient_lstate_t *parent = lineGetState(fixture->parent, fixture->mux);
        mxbRequire(lineCanStartWork(fixture->parent, fixture->mux) && ! parent->children_count,
                   "surviving parent retained a service");
        if (fixture->credit)
            mxbRequire(! muxCreditCount(parent->parent_state->credit), "DONE did not reclaim the slot");
        mxbMuxClientFinishParent(fixture);
        twfReleaseObservedLine(fixture->parent);
        fixture->parent = NULL;
    }
    muxclientTunnelOnWorkerStop(fixture->mux, 0, wwLifecycleProcessShutdown());
    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    twfChainDestroy(fixture->chain);
    fixture->chain = NULL;
    tunnelDestroy(fixture->parent_peer);
    tunnelDestroy(fixture->mux);
    fixture->parent_peer = NULL;
    fixture->mux         = NULL;
}
