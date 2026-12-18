#pragma once

/* Real TcpListener children and a real reactive MuxClient. The final
 * transport records parent traffic and supplies the TCP pressure gate. */
static line_t *pressured_parent;

static void registerParent(tunnel_t *t, line_t *line)
{
    twfRequire(pressured_parent == NULL, "Mux replaced a pressured parent");
    pressured_parent = line;
    lineRef(line);
    twfNextInit(t, line);
}

static wio_t *acceptMuxChild(twf_worker_env_t *env, int *peer_fd, bool through_wake)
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
        observed_read_io     = io;
        observed_read_starts = 0;
        twfRequire(wloopPostEvent(env->loop, &event) && wloopProcessEvents(env->loop, 0) >= 0,
                   "Mux accept did not reach the listener");
    }
    else
        tcplistenerOnInboundConnected(&event);
    twfRequire(weventGetUserdata(io) != NULL && ! wioIsClosed(io), "Mux accept lost the listener");
    return io;
}

static void runAcceptedMuxPauseCase(bool yield_first)
{
    twfSetCase(yield_first ? "TcpListener inherits Mux pressure across a worker yield"
                           : "TcpListener joins a pressured Mux parent before its first read");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 64);
    const uint32_t previous_ram_profile = GSTATE.ram_profile;
    GSTATE.ram_profile                  = kRamProfileL2Memory;
    node_t mux_node                     = nodeMuxClientGet();
    mux_node.node_settings_json =
        cJSON_Parse("{\"mode\":\"counter\",\"connection-capacity\":4,\"keepalive\":false,"
                    "\"parent-write-buffer-pause-threshold\":1,\"parent-write-buffer-resume-threshold\":0}");
    twfRequire(mux_node.node_settings_json != NULL, "Mux settings failed");
    adapter  = tunnelCreate(NULL, sizeof(adapter_tstate_t), sizeof(adapter_lstate_t));
    neighbor = mux_node.createHandle(&mux_node);
    twfRequire(adapter != NULL && neighbor != NULL, "failed to create Mux listener fixture");
    adapter_tstate_t   *ts        = tunnelGetState(adapter);
    local_idle_table_t *tables[1] = {NULL};
    ts->idle_tables               = tables;
    ts->initial_idle_timeout_ms = ts->active_idle_timeout_ms = 60000;
    adapter->fnEstD                                          = tcplistenerTunnelDownStreamEst;
    adapter->fnFinD                                          = tcplistenerTunnelDownStreamFinish;
    adapter->fnPauseD                                        = tcplistenerTunnelDownStreamPause;
    adapter->fnResumeD                                       = tcplistenerTunnelDownStreamResume;
    twf_trace_t trace                                        = {0};
    tunnel_t   *transport                                    = twfCreateNextTunnel(&trace);
    pressured_parent                                         = NULL;
    transport->fnInitU                                       = registerParent;
    tunnelBind(adapter, neighbor);
    tunnelBind(neighbor, transport);
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {adapter, neighbor, transport}, 3, false);

    int               peer[2];
    wio_t            *first_io   = acceptMuxChild(&env, &peer[0], false);
    adapter_lstate_t *first      = weventGetUserdata(first_io);
    line_t           *first_line = first->line;
    lineRef(first_line);
    twfRequire(pressured_parent != NULL && (wioGetEvents(first_io) & WW_READ), "first child failed to start");
    tunnelPrevDownStreamPause(transport, pressured_parent);
    sbuf_t *buf = bufferpoolGetSmallBuffer(env.pool);
    sbufWrite(buf, "A", 1);
    sbufSetLength(buf, 1);
    tunnelNextUpStreamPayload(adapter, first_line, buf);
    for (unsigned i = 0; i < 8 && (! first->read_paused || ! list_empty(&env.loop->deferred)); ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(first->read_paused && ! (wioGetEvents(first_io) & WW_READ) && trace.next_payload == 0,
               "first child did not establish the Mux parent hold");

    twf_adapter_yield_t test = {0};
    if (yield_first)
        twfAdapterYieldStart(&test, kTunnelDispatchQuantum);
    wio_t            *second_io   = acceptMuxChild(&env, &peer[1], true);
    adapter_lstate_t *second      = weventGetUserdata(second_io);
    line_t           *second_line = second->line;
    lineRef(second_line);
    if (yield_first)
    {
        twfRequire(linePendingDispatchCount(second_line) != 0 && observed_read_starts == 0,
                   "first read preceded the yielded startup feedback");
        twfAdapterYieldFinish(&test);
    }
    for (unsigned i = 0; i < 8 && ! second->read_paused; ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(second->read_paused && observed_read_starts == 0 && ! (wioGetEvents(second_io) & WW_READ) &&
                   trace.next_init == 1 && trace.next_payload == 0,
               "listener started a read before inherited parent pressure settled");
    tunnelPrevDownStreamResume(transport, pressured_parent);
    for (unsigned i = 0; i < 8 && (first->read_paused || second->read_paused); ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(observed_read_starts == 1 && (wioGetEvents(second_io) & WW_READ) && trace.next_payload != 0,
               "parent release did not start the accepted child exactly once");
    observed_read_io = NULL;
    wioClose(first_io);
    wioClose(second_io);
    neighbor->onWorkerStop(neighbor, 0, wwLifecycleProcessShutdown());
    twfReleaseObservedLine(first_line);
    twfReleaseObservedLine(second_line);
    twfReleaseObservedLine(pressured_parent);
    pressured_parent = NULL;
    localidletableDestroy(tables[0]);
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
