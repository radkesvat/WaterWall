/*
 * Covers: udplistener mux shutdown order; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseUdpSourceDrainsBeforeMuxWorkerStop, caseUdpSourceDrainWithoutMux
 * CTest: waterwall.udplistener_mux_shutdown_order_unit
 */
#include "MuxClient/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_shutdown.h"
#include "udplistener_shutdown_fixture.h"

enum
{
    kShutdownIdleHash     = 0x44
};

static const char *modeName(uint8_t mode)
{
    switch (mode)
    {
    case kConcurrencyModeCounter:
        return "counter";
    case kConcurrencyModeTimer:
        return "timer";
    case kConcurrencyModeFixedConnectionsCount:
        return "fixed";
    default:
        return "unknown";
    }
}

static void caseUdpSourceDrainsBeforeMuxWorkerStop(uint8_t mode)
{
    char case_name[96];
    snprintf(case_name, sizeof(case_name), "UdpListener source drains before %s Mux worker stop", modeName(mode));
    twfSetCase(case_name);

    twf_worker_env_t env;
    twf_trace_t      trace = {0};
    twfWorkerEnvSetup(&env, 8192, kMuxFrameLength * 2U);

    tunnel_t *udp = udplistenerShutdownFixtureCreateTunnel();
    node_t    mux_node = {.type = (char *) "MuxClient", .required_padding_left = kMuxFrameLength * 2U};
    tunnel_t *mux      = tunnelCreate(
        &mux_node, sizeof(muxclient_tstate_t) + sizeof(muxclient_worker_state_t), sizeof(muxclient_lstate_t));
    tunnel_t *next = twfCreateNextTunnel(&trace);
    twfRequire(udp != NULL && mux != NULL, "failed to create the UdpListener/MuxClient shutdown fixture");

    mux->onLineCleanup = muxclientCleanup;
    mux->fnInitU       = muxclientTunnelUpstreamInit;
    mux->fnFinishU     = muxChildFinish;
    tunnelBind(udp, mux);
    tunnelBind(mux, next);

    tunnel_t       *path[] = {udp, mux, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);

    muxclient_tstate_t *ts            = tunnelGetState(mux);
    ts->concurrency_mode              = mode;
    ts->concurrency_capacity          = 16;
    ts->concurrency_duration          = UINT32_MAX;
    ts->limits.max_children                  = kMuxDefaultMaxChildrenPerParent;
    ts->limits.child_buffer_limit            = kMuxDefaultChildBufferLimit;
    ts->limits.child_buffer_resume_threshold = kMuxDefaultChildBufferResumeThreshold;
    ts->limits.parent_buffer_limit           = kMuxDefaultParentBufferLimit;
    ts->limits.parent_write_pause_threshold  = kMuxDefaultParentWritePauseThreshold;
    ts->limits.parent_write_resume_threshold = kMuxDefaultParentWriteResumeThreshold;
    ts->limits.parent_write_limit            = kMuxDefaultParentWriteLimit;
    ts->limits.detached_buffer_limit         = kMuxMinimumDetachedBufferLimit;
    ts->limits.detached_child_limit          = kMuxMinimumDetachedChildLimit;
    ts->workers_count                 = 1;
    muxReactiveWorkerInit(&ts->worker_states[0].reactive);
    muxDetachedInit(&ts->worker_states[0].credit.detached, &ts->limits, &ts->memory_budget);

    if (mode == kConcurrencyModeFixedConnectionsCount)
    {
        ts->fixed_connections_count   = 1;
        ts->fixed_parent_lines        = memoryAllocateZero(sizeof(*ts->fixed_parent_lines));
        twfRequire(ts->fixed_parent_lines != NULL, "failed to allocate fixed Mux selection storage");
    }

    line_t *child = twfObservedLine(udp);

    local_idle_table_t *idle_table = localIdleTableCreate(env.loop);
    twfRequire(idle_table != NULL, "failed to create the UdpListener owner inventory");
    local_idle_table_t *idle_tables[1] = {idle_table};
    udpsock_t           socket         = {.io = NULL, .idle_tables = idle_tables};
    twfRequire(udplistenerShutdownFixtureAttach(udp, child, idle_table, &socket, kShutdownIdleHash) != NULL,
               "failed to publish the UdpListener line before Init");

    // Supply the stream offer at the seam that stands in for intervening framing.
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child), IP_PROTO_TCP);
    tunnelNextUpstreamInit(udp, child);
    muxclient_lstate_t *parent_ls = ts->worker_states[0].owned_parents;
    twfRequire(parent_ls != NULL && trace.next_init == 1 && lineCanStartWork(parent_ls->l, next),
               "Mux did not publish and initialize its carrier");
    line_t *parent = parent_ls->l;
    lineRef(parent);
    twfRequire(muxChildCount(parent_ls) == 1, "the real Mux Init did not attach the UdpListener-owned child");

    twfBeginWorkerQuiesce(&env.worker);
    localidletableQuiesce(idle_table);
    muxclientTunnelOnWorkerQuiesce(mux, 0, wwLifecycleProcessShutdown());
    twfDrainWorkerDispatch(&env.worker);
    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequire(socket.idle_tables[0] == NULL, "SocketManager retained the drained UdpListener inventory");
    twfRequire(! lineIsAlive(child), "UdpListener source drain left its owned child alive");
    twfRequire(lineIsAlive(parent) && muxChildCount(parent_ls) == 0,
               "source shutdown did not detach exactly the Mux child");
    twfRequireEqualU32(trace.prev_finish, 0, "Mux reflected Finish toward the source owner");

    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequireEqualU32(trace.prev_finish, 0, "repeated SocketManager drain emitted another source Finish");

    muxclientTunnelOnWorkerStop(mux, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(parent), "Mux worker stop left its zero-child internal parent alive");
    twfRequireEqualU32(trace.next_finish, 0, "shutdown sent Finish from an aborted parent");
    muxclientTunnelOnWorkerStop(mux, 0, wwLifecycleProcessShutdown());
    twfRequireEqualU32(trace.next_finish, 0, "repeated Mux worker stop reclosed its internal parent");

    twfRequireLineStateZeroed(child, udp, "UdpListener state survived source-owner drain");
    twfRequireLineStateZeroed(child, mux, "Mux borrowed-child state survived source-owner drain");
    twfRequireLineStateZeroed(parent, mux, "Mux parent state survived worker stop");
    twfReleaseObservedLine(child);
    twfReleaseObservedLine(parent);
    twfRequireNoLeakedBuffers();

    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    memoryFree(ts->fixed_parent_lines);

    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(mux);
    tunnelDestroy(udp);
    twfWorkerEnvTeardown(&env);
}

static void caseUdpSourceDrainWithoutMux(void)
{
    twfSetCase("UdpListener source drain does not depend on a Mux neighbour");

    twf_worker_env_t env;
    twf_trace_t      trace = {0};
    twfWorkerEnvSetup(&env, 4096, 0);

    tunnel_t *udp  = udplistenerShutdownFixtureCreateTunnel();
    tunnel_t *next = twfCreateNextTunnel(&trace);
    twfRequire(udp != NULL, "failed to create the UdpListener control fixture");
    tunnelBind(udp, next);
    tunnel_t       *path[] = {udp, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);

    line_t             *line       = twfObservedLine(udp);
    local_idle_table_t *idle_table = localIdleTableCreate(env.loop);
    twfRequire(idle_table != NULL, "failed to create the UdpListener control inventory");
    local_idle_table_t *idle_tables[1] = {idle_table};
    udpsock_t           socket         = {.io = NULL, .idle_tables = idle_tables};
    twfRequire(udplistenerShutdownFixtureAttach(udp, line, idle_table, &socket, kShutdownIdleHash) != NULL,
               "failed to publish the UdpListener control line");
    tunnelNextUpstreamInit(udp, line);
    twfBeginWorkerQuiesce(&env.worker);
    localidletableQuiesce(idle_table);
    twfDrainWorkerDispatch(&env.worker);

    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequire(! lineIsAlive(line), "non-Mux UdpListener source drain left its line alive");
    twfRequireEqualU32(trace.next_finish, 0, "non-Mux shutdown sent Finish after abort");
    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequireEqualU32(trace.next_finish, 0, "repeated non-Mux source drain emitted another Finish");

    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(udp);
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    caseUdpSourceDrainsBeforeMuxWorkerStop(kConcurrencyModeCounter);
    caseUdpSourceDrainsBeforeMuxWorkerStop(kConcurrencyModeTimer);
    caseUdpSourceDrainsBeforeMuxWorkerStop(kConcurrencyModeFixedConnectionsCount);
    caseUdpSourceDrainWithoutMux();
    puts("UdpListener/MuxClient shutdown ordering tests passed");
    return 0;
}
