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
#include "net/tunnel_flow_advanced.h"

#include "MuxCommon/mux_settings.h"
#include "mux_tls_close_backpressure_fixture.h"
#include "muxserver_fixture.h"

static mxb_fixture_t *mxbServerFixtureFromEndpoint(tunnel_t *endpoint)
{
    return *(mxb_fixture_t **) tunnelGetState(endpoint);
}

static input_result_t mxbServerParentPayload(tunnel_t *endpoint, line_t *parent, input_t *input)
{
    sbuf_t        *buf     = inputTake(input);
    mxb_fixture_t *fixture = mxbServerFixtureFromEndpoint(endpoint);
    mxbObserveParent(fixture, parent, buf);
    return kInputReady;
}

static void mxbServerParentFinish(tunnel_t *endpoint, line_t *parent)
{
    discard endpoint;
    discard parent;
    mxbRequire(false, "unexpected parent Finish during child drain");
}

void mxbMuxServerCreate(mxb_fixture_t *fixture)
{
    fixture->mux =
        tunnelCreate(NULL, sizeof(muxserver_tstate_t) + sizeof(muxserver_worker_state_t), sizeof(muxserver_lstate_t));
    fixture->parent_peer = tunnelCreate(NULL, sizeof(mxb_fixture_t *), 0);
    mxbRequire(fixture->mux != NULL && fixture->parent_peer != NULL, "failed to create MuxServer composition tunnels");

    *(mxb_fixture_t **) tunnelGetState(fixture->parent_peer) = fixture;
    fixture->parent_peer->fnPayloadD                         = mxbServerParentPayload;
    fixture->parent_peer->fnFinishD                          = mxbServerParentFinish;
    tunnelBind(fixture->parent_peer, fixture->mux);

    muxserver_tstate_t *ts            = tunnelGetState(fixture->mux);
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
    muxserverTestBind(fixture->mux);
    ts->max_live_children                 = 16;
    ts->memory_fallback_max_live_children = 16;
    ts->memory_high_watermark_percent     = 85;
    ts->memory_low_watermark_percent      = 75;
    ts->initial_child_idle_timeout_ms     = kMuxDefaultInitialChildIdleTimeoutMs;
    ts->active_child_idle_timeout_ms      = kMuxDefaultActiveChildIdleTimeoutMs;
}

void mxbMuxServerFeedParent(mxb_fixture_t *fixture, bool include_close)
{
    tunnelNextUpstreamPayload(fixture->parent_peer, fixture->parent, mxbMakeParentBatch(fixture, 1, include_close));
}

void mxbMuxServerFinishParent(mxb_fixture_t *fixture)
{
    tunnelCloseFrom(fixture->parent_peer, fixture->parent);
    mxbRunContinuations();
}

bool mxbMuxServerChildIsPaused(const mxb_fixture_t *fixture)
{
    return tunnelConsumerPaused(fixture->mux, fixture->child, true);
}

bool mxbMuxServerChildIsPeerDraining(const mxb_fixture_t *fixture)
{
    muxserver_lstate_t *child = lineGetState(fixture->child, fixture->mux);
    if (fixture->credit)
        return child->parent && mxbMuxServerChildIsPaused(fixture) &&
               tunnelConsumerPaused(fixture->tls, fixture->child, fixture->client);
    return ! lineTunnelIsAttached(fixture->child, fixture->mux) && lineHasCloseDeadline(fixture->child);
}

bool mxbMuxServerChildIsDetached(const mxb_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    if (! fixture->credit)
        return ! lineTunnelIsAttached(fixture->child, fixture->mux) && lineHasCloseDeadline(fixture->child) &&
               ts->worker_states[0].reactive.detached_count == 1 && linePayloadParked(fixture->child, true);
    mux_line_t *child = lineGetState(fixture->child, fixture->mux);
    return ! child->parent && child->close_state == kMuxChildCloseDetached &&
           child->packed.budget == &ts->worker_states[0].credit.detached.budget && child->detached_blocked;
}

size_t mxbMuxServerChildQueuedBytes(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return lineQueuedCost(fixture->child, true).bytes;
    muxserver_lstate_t *child_ls = lineGetState(fixture->child, fixture->mux);
    return bufferqueueGetLength(&child_ls->packed);
}

size_t mxbMuxServerChildQueueCharge(const mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return lineQueuedCost(fixture->child, true).charge;
    muxserver_lstate_t *child_ls = lineGetState(fixture->child, fixture->mux);
    return bufferqueueGetCharge(&child_ls->packed);
}

size_t mxbMuxServerParentQueueCharge(const mxb_fixture_t *fixture)
{
    muxserver_lstate_t *parent_ls = lineGetState(fixture->parent, fixture->mux);
    return muxChildQueueUsage(parent_ls->parent_state).charge;
}

size_t mxbMuxServerBlockedChildren(const mxb_fixture_t *fixture)
{
    muxserver_tstate_t       *ts     = tunnelGetState(fixture->mux);
    muxserver_worker_state_t *worker = &ts->worker_states[0];
    return fixture->credit ? worker->credit.detached.blocked_count : worker->reactive.blocked_count;
}

size_t mxbMuxServerDetachedCharge(const mxb_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    muxserver_worker_state_t *worker = &ts->worker_states[0];
    return bufferbudgetGetUsage(fixture->credit ? &worker->credit.detached.budget : &worker->reactive.detached).charge;
}

void mxbMuxServerDestroy(mxb_fixture_t *fixture)
{
    muxserver_tstate_t *ts = tunnelGetState(fixture->mux);
    muxDetachedCheck(&ts->worker_states[0].credit.detached);

    if (fixture->parent)
    {
        muxserver_lstate_t *parent = lineGetState(fixture->parent, fixture->mux);
        mxbRequire(lineCanStartWork(fixture->parent, fixture->mux) && ! muxChildCount(parent),
                   "surviving parent retained a service");
        if (fixture->credit)
            mxbRequire(! muxCreditCount(parent->parent_state->credit), "DONE did not reclaim the slot");
        mxbMuxServerFinishParent(fixture);
        twfReleaseObservedLine(fixture->parent);
        fixture->parent = NULL;
    }
    muxTestStopWorker(fixture->mux, &fixture->env.worker);
    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    twfChainDestroy(fixture->chain);
    fixture->chain = NULL;
    tunnelDestroy(fixture->parent_peer);
    tunnelDestroy(fixture->mux);
    fixture->parent_peer = NULL;
    fixture->mux         = NULL;
}
