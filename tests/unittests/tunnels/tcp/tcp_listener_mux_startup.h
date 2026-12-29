#pragma once
#include "MuxCommon/mux_line.h"
#include "MuxCommon/reactive/encode.h"
#include "fixtures/worker_shutdown.h"

/* Real TcpListener children and a real reactive MuxClient. The final
 * transport records parent traffic and supplies the TCP pressure gate. */
static line_t   *pressured_parent;
static tunnel_t *mux_transport;
typedef enum
{
    kLowThreshold,
    kFullWriter,
    kQueuedInit,
    kEarlyRelease
} mux_startup_t;

static void submitChildInit(void *context)
{
    tunnelNextUpstreamInit(adapter, context);
}

static void startChildRead(void *context)
{
    twfRequire(tcpAdapterStartRead(context), "could not arm a child with pending Init");
}

/* A real accept enters on its own turn. To exercise a pending companion
 * Init, prepare an attached socket and submit Init from the parent line. */
static void queueChildInit(wevent_t *event)
{
    socket_accept_result_t *result = weventGetUserdata(event);
    adapter_tstate_t       *ts     = tunnelGetState(adapter);
    line_t                 *child  = lineCreateForTunnel(adapter, result->wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child), IP_PROTO_TCP);
    wioAttach(event->loop, result->io);
    twfRequire(tcpAdapterAttach(adapter,
                                child,
                                result->io,
                                ts->idle_tables[result->wid],
                                false,
                                ts->initial_idle_timeout_ms,
                                ts->active_idle_timeout_ms),
               "queued child socket setup failed");
    wioSetCallBackRead(result->io, tcpAdapterOnRead);
    socketacceptresultDestroy(result);
    twfRequire(tunnelRunRoot(mux_transport, pressured_parent, submitChildInit, child) &&
                   tunnelRunRoot(adapter, child, startChildRead, lineGetState(child, adapter)),
               "queued child startup turn denied");
}

static void registerParent(tunnel_t *t, line_t *line)
{
    twfRequire(pressured_parent == NULL, "Mux replaced a pressured parent");
    pressured_parent = line;
    lineRef(line);
    twfNextInit(t, line);
}

static wio_t *acceptMuxChild(twf_worker_env_t *env, int *peer_fd, bool through_wake, mux_startup_t mode)
{
    int sockets[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0, "Mux accept socketpair failed");
    *peer_fd        = sockets[1];
    wio_t     *io   = wioGet(env->loop, sockets[0]);
    sockaddr_u peer = {0};
    twfRequire(io != NULL && sockaddrSetIpAddressPort(&peer, "127.0.0.1", 1234) == 0, "Mux accept WIO");
    wioSetPeerAddr(io, &peer.sa, (int) sockaddrLen(&peer));
    wioSetLocaladdr(io, &peer.sa, (int) sockaddrLen(&peer));
    wioDetach(io);

    socket_accept_result_t *result = memoryAllocateZero(sizeof(*result));
    *result        = (socket_accept_result_t) {.io = io, .tunnel = adapter, .wid = 0, .real_localport = 1234};
    wevent_t event = {.loop = env->loop, .userdata = result, .cb = tcplistenerOnInboundConnected};
    if (through_wake)
    {
        if (mode != kLowThreshold)
            twfRequire(write(*peer_fd, "B", 1) == 1, "could not make the new socket readable before accept");
        if (mode == kQueuedInit)
            event.cb = queueChildInit;
        observed_read_io     = io;
        observed_read_starts = 0;
        twfRequire(wloopPostEvent(env->loop, &event) && wloopProcessEvents(env->loop, 0) >= 0,
                   "Mux accept did not reach the listener");
    }
    else
        wloopInvokeNormalCallback(env->loop, acceptSocket, &event);
    twfRequire(weventGetUserdata(io) != NULL && ! wioIsClosed(io), "Mux accept lost the listener");
    return io;
}

static void firstChildRead(wevent_t *event)
{
    wioHandleRead(weventGetUserdata(event), event->privdata);
}

static void runAcceptedMuxPauseCase(mux_startup_t mode)
{
    const bool         full    = mode != kLowThreshold;
    static const char *names[] = {"TcpListener joins a pressured Mux parent before starting reads",
                                  "a full Mux writer delays the first TCP read",
                                  "early TCP read stays behind queued Mux Init",
                                  "parent pressure clears with child Est queued"};
    twfSetCase(names[mode]);
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 64);
    const uint32_t previous_ram_profile = GSTATE.ram_profile;
    GSTATE.ram_profile                  = kRamProfileL2Memory;
    node_t mux_node                     = nodeMuxClientGet();
    mux_node.node_settings_json =
        cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":4,\"keepalive\":false,"
                    "\"parent-write-buffer-pause-threshold\":1,\"parent-write-buffer-resume-threshold\":0}");
    twfRequire(mux_node.node_settings_json != NULL, "Mux settings failed");
    sbuf_t *buf = bufferpoolGetSmallBuffer(env.pool);
    sbufAppendBytesInPlace(buf, "A", 1);
    mux_encoding_t geometry;
    twfRequire(muxMeasureEncoding(env.pool, buf, true, &geometry) == kMuxEncodeSuccess && geometry.slots == 1,
               "unexpected Mux admission geometry");
    const size_t charge = geometry.charge + tunnelQueuedEventSize();
    if (full)
        twfRequire(cJSON_AddNumberToObject(mux_node.node_settings_json, "parent-write-buffer-limit", (double) charge) !=
                       NULL,
                   "cannot configure exact writer limit");
    adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor = mux_node.createHandle(&mux_node);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create Mux listener fixture");
    adapter_tstate_t   *ts        = tunnelGetState(adapter);
    local_idle_table_t *tables[1] = {NULL};
    ts->idle_tables               = tables;
    ts->initial_idle_timeout_ms = ts->active_idle_timeout_ms = 60000;
    adapter->onLineCleanup                                   = tcpAdapterCleanup;
    adapter->fnEstD                                          = tcplistenerTunnelDownstreamEst;
    adapter->fnFinishD                                       = tcplistenerTunnelDownstreamFinish;
    adapter->onRetryUpstream                                 = tcpAdapterRetryRead;
    uint8_t     wire[128];
    twf_trace_t trace     = {.capture = wire, .capture_capacity = sizeof(wire)};
    tunnel_t   *transport = twfCreateNextTunnel(&trace);
    pressured_parent      = NULL;
    transport->fnInitU    = registerParent;
    mux_transport         = transport;
    tunnelBind(adapter, neighbor);
    tunnelBind(neighbor, transport);
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {adapter, neighbor, transport}, 3, false);

    int               peer[2];
    wio_t            *first_io   = acceptMuxChild(&env, &peer[0], false, mode);
    adapter_lstate_t *first      = weventGetUserdata(first_io);
    line_t           *first_line = first->line;
    lineRef(first_line);
    twfRequire(pressured_parent != NULL && (wioGetEvents(first_io) & WW_READ), "first child failed to start");
    tunnelHoldPressure(transport, pressured_parent, true);
    // Drive the real read root so the first child samples its writer after handoff.
    wevent_t read_event = {.cb = firstChildRead, .userdata = first_io, .privdata = buf};
    twfRequire(wloopPostEvent(env.loop, &read_event) && wloopProcessEvents(env.loop, 0) >= 0,
               "could not submit first read");
    for (unsigned i = 0;
         i < 8 && (! tunnelConsumerPaused(adapter, first_line, true) || ! list_empty(&env.loop->deferred));
         ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(tunnelConsumerPaused(adapter, first_line, true) && ! (wioGetEvents(first_io) & WW_READ) &&
                   trace.next_payload == 0,
               "first child did not establish the Mux parent hold");

    mux_line_t     *parent = lineGetState(pressured_parent, neighbor);
    mux_parent_output_t *output = &parent->parent_state->output;
    twfRequire(muxOutputCharge(output) == charge && muxOutputCount(output) == 1,
               "first write did not establish its exact Mux charge");

    twf_adapter_yield_t test = {0};
    if (full)
        twfAdapterYieldStart(&test, kTunnelDispatchQuantum);
    wio_t            *second_io   = acceptMuxChild(&env, &peer[1], true, mode);
    adapter_lstate_t *second      = weventGetUserdata(second_io);
    line_t           *second_line = second->line;
    lineRef(second_line);
    if (full)
    {
        twfRequire(lineTunnelIsAttached(second_line, neighbor) == (mode != kQueuedInit) &&
                       observed_read_starts == (mode == kQueuedInit) &&
                       ((wioGetEvents(second_io) & WW_READ) != 0) == (mode == kQueuedInit),
                   "startup did not distinguish an active hold from a queued Init");
        if (mode != kQueuedInit)
            twfRequire(tunnelInputHeld(neighbor, second_line, true) && tunnelRetryPending(adapter, second_line, true),
                       "a full writer left its new child unguarded during startup");
        twfAdapterYieldFinish(&test);
        if (mode == kEarlyRelease)
            tunnelReleaseUpstreamInput(transport, pressured_parent);
        // A real readable socket is polled before the next dispatch turn.
        discard wloopProcessEvents(env.loop, 0);
    }
    if (mode != kEarlyRelease)
    {
        for (unsigned i = 0; i < 16 && ! tunnelConsumerPaused(adapter, second_line, true); ++i)
            discard wloopProcessEvents(env.loop, 0);
        twfRequire(tunnelConsumerPaused(adapter, second_line, true) && observed_read_starts == (mode == kQueuedInit) &&
                       ((wioGetEvents(second_io) & WW_READ) != 0) == (mode == kQueuedInit) && trace.next_init == 1 &&
                       ! trace.next_payload && ! trace.next_finish && lineCanStartWork(first_line, adapter) &&
                       lineCanStartWork(pressured_parent, transport) && muxOutputCharge(output) == charge &&
                       muxOutputCount(output) == 1 &&
                       lineQueuedPayloadCount(second_line, true) == (unsigned) (mode == kQueuedInit) &&
                       lineQueuedCost(second_line, true).bytes == (size_t) (mode == kQueuedInit) &&
                       (mode != kQueuedInit || linePayloadParked(second_line, true)),
                   "early read entered the writer or escaped the new child's gate");
        tunnelReleaseUpstreamInput(transport, pressured_parent);
    }
    const size_t frame_pair = 2 * kMuxFrameLength + 1;
    const size_t expected   = full ? 2 * frame_pair : frame_pair;
    for (unsigned i = 0; i < 32 && (tunnelConsumerPaused(adapter, first_line, true) ||
                                    tunnelConsumerPaused(adapter, second_line, true) || trace.capture_len < expected);
         ++i)
        discard wloopProcessEvents(env.loop, 0);
    // When reads started after Init, B itself fills the one-frame
    // budget. The adapter stops after handing B off and restarts once
    // that frame drains. The optimistic read before a queued Init
    // already completed its pressure check before B reached Mux.
    const unsigned starts = full && mode != kQueuedInit ? 2 : 1;
    twfRequire(
        ! tunnelConsumerPaused(adapter, first_line, true) && ! tunnelConsumerPaused(adapter, second_line, true) &&
            (wioGetEvents(second_io) & WW_READ) && observed_read_starts == starts && ! trace.next_finish &&
            ! lineQueuedPayloadCount(second_line, true) && ! muxOutputCharge(output) && trace.capture_len == expected,
        "transport release failed to replay each admitted child once");
    for (unsigned i = 0; i < (full ? 2U : 1U); ++i)
    {
        const uint8_t *start = wire + frame_pair * i;
        mux_frame_t    open, data;
        muxDecodeFrameHeader(start, &open);
        muxDecodeFrameHeader(start + kMuxFrameLength, &data);
        twfRequire(open.flags == kMuxFlagOpen && ! open.length && open.cid == i + 1 && data.flags == kMuxFlagData &&
                       data.length == 1 && data.cid == open.cid && start[2 * kMuxFrameLength] == (uint8_t) ('A' + i),
                   "Mux Open or Data was missing, repeated or reordered");
    }
    twfRequire(write(peer[0], "C", 1) == 1, "failed to feed the earlier sibling");
    for (unsigned i = 0; i < 16 && trace.capture_len == expected; ++i)
        discard wloopProcessEvents(env.loop, 0);
    mux_frame_t sibling;
    twfRequire(trace.capture_len == expected + kMuxFrameLength + 1, "sibling Data length");
    muxDecodeFrameHeader(wire + expected, &sibling);
    twfRequire(trace.capture_len == expected + kMuxFrameLength + 1 && sibling.flags == kMuxFlagData &&
                   sibling.cid == 1 && sibling.length == 1 && wire[trace.capture_len - 1] == 'C',
               "writer release interrupted an existing sibling");
    observed_read_io = NULL;
    wioClose(first_io);
    wioClose(second_io);
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    tcplistenerTunnelOnQuiesceRequest(adapter, context);
    twfBeginWorkerQuiesce(&env.worker);
    tcplistenerTunnelOnWorkerQuiesce(adapter, 0, context);
    neighbor->onWorkerQuiesce(neighbor, 0, context);
    twfDrainWorkerDispatch(&env.worker);
    tcplistenerTunnelOnWorkerStop(adapter, 0, context);
    neighbor->onWorkerStop(neighbor, 0, context);
    twfReleaseObservedLine(first_line);
    twfReleaseObservedLine(second_line);
    twfReleaseObservedLine(pressured_parent);
    pressured_parent = NULL;
    twfRequire(! tables[0], "worker Stop retained the listener idle table");
    close(peer[0]);
    close(peer[1]);
    twfChainDestroy(chain);
    tunnelDestroy(adapter);
    neighbor->onDestroy(neighbor, wwLifecycleProcessShutdown());
    tunnelDestroy(transport);
    memoryFree(mux_node.type);
    cJSON_Delete(mux_node.node_settings_json);
    GSTATE.ram_profile = previous_ram_profile;
    twfWorkerEnvTeardown(&env);
}
