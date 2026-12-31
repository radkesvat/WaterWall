#pragma once
#include "fixtures/payload_gate.h"
#include "net/tunnel_flow_advanced.h"
#include "udp_activity.h"

static void testPausedListenerReadAtDeadline(void)
{
    twfSetCase("a paused UDP peer checks its closing deadline before dropping input");
    udplistener_test_fixture_t f;
    setupFixture(&f);
    local_idle_table_t *tables[1] = {NULL};
    udpsock_t           socket    = {.idle_tables = tables, .listener_fd = -1};
    sendFiltered(&f, &socket);
    line_t *line = f.accepted_line;
    lineRef(line);
    queueHeldClose(f.next, f.listener, line, true);
    wloopEnterOperation();
    twfSetTimeMS(twfCloseDeadlineMS(line));
    sendFiltered(&f, &socket);
    twfRequire(line->aborting && f.accepted_payload_calls == 1, "paused UDP peer missed the closing deadline");
    twfSetTimeMS(0);
    wloopLeaveOperation(f.env.loop);
    twfReleaseObservedLine(line);
    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}

static wio_t *activitySocket(wloop_t *loop, uint16_t port)
{
    int pair[2];
    twfRequire(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) == 0, "UDP activity pair");
    close(pair[1]);
    wio_t     *io = wioGet(loop, pair[0]);
    sockaddr_u local;
    twfRequire(io != NULL && sockaddrSetIpAddressPort(&local, "127.0.0.2", port) == 0, "UDP activity WIO");
    wioSetType(io, WIO_TYPE_UDP);
    wioSetLocaladdr(io, &local.sa, sockaddrLen(&local));
    return io;
}

wio_t *__wrap_boundUdpSocketCreate(wloop_t *loop, const bound_udp_config_t *config);
wio_t *__real_boundUdpSocketCreate(wloop_t *loop, const bound_udp_config_t *config);
wio_t *__wrap_boundUdpSocketCreate(wloop_t *loop, const bound_udp_config_t *config)
{
    return controlled_endpoints ? activitySocket(loop, 35002) : __real_boundUdpSocketCreate(loop, config);
}

static void testDynamicActivity(void)
{
    twfSetCase("dynamic listener association expires independently of its pinned endpoint");
    udplistener_test_fixture_t f;
    setupFixture(&f);
    activitySetup();
    udplistener_dynamic_endpoint_open_request_t req = {.expected_peer_ip.type = IPADDR_TYPE_V4,
                                                       .expected_source_port  = 35001};
    udplistener_dynamic_endpoint_open_result_t  result;
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &req.expected_peer_ip.u_addr.ip4) != 0 &&
                   f.provider.open(f.listener, 0, &req, &result) && f.provider.activate(f.listener, result.handle),
               "dynamic endpoint open");
    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(f.listener, result.handle);
    sockaddr_u                      peer;
    twfRequire(ep && sockaddrSetIpAddressPort(&peer, "127.0.0.1", 35001) == 0, "dynamic activity peer");
    wioSetPeerAddr(ep->wio, &peer.sa, sockaddrLen(&peer));
    udplistenerOnDynamicEndpointRead(ep->wio, bufferpoolGetSmallBuffer(f.env.pool));
    line_t *line = ep->line;
    twfRequire(line && f.accepted_payload_calls == 1, "empty inbound datagram did not create an association");
    lineRef(line);
    udplistener_lstate_t *ls   = lineGetState(line, f.listener);
    local_idle_item_t    *item = ls->idle_handle;
    const uint64_t        now  = wloopNowMonotonicMS(f.env.loop);
    twfRequire(item && item->expire_at_ms == now + kUdpKeepExpireTime,
               "dynamic endpoint started without an active idle item");

    localidletableTestSetNowMS(item->table, now + 100);
    tunnelHoldUpstreamInput(f.next, line);
    udplistenerOnDynamicEndpointRead(ep->wio, bufferpoolGetSmallBuffer(f.env.pool));
    tunnelReleaseUpstreamInput(f.next, line);
    activity_error = EAGAIN;
    tunnelPrevDownstreamPayload(f.next, line, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(activity_sends == 1 && f.accepted_payload_calls == 1 && item->expire_at_ms == now + kUdpKeepExpireTime,
               "a dropped empty datagram refreshed inactivity");
    activity_error = 0;
    tunnelPrevDownstreamPayload(f.next, line, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(activity_sends == 2 && item->expire_at_ms == now + 100 + kUdpKeepExpireTime,
               "empty dynamic send did not count as activity");
    localidletableTestSetNowMS(item->table, now + 200);
    udplistenerOnDynamicEndpointRead(ep->wio, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(f.accepted_payload_calls == 2 && item->expire_at_ms == now + 200 + kUdpKeepExpireTime,
               "empty dynamic input did not count as activity");
    localidletableTestSetNowMS(item->table, item->expire_at_ms);
    localidletableTestRunExpiry(item->table);
    twfRequire(! lineIsAlive(line) && ep->line == NULL && f.accepted_finish_calls == 1,
               "dynamic peer expiry lost its endpoint or retained its line");
    udplistenerOnDynamicEndpointRead(ep->wio, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(ep->line && ep->line != line && f.accepted_init_calls == 2 && f.accepted_payload_calls == 3,
               "dynamic endpoint did not create a fresh association");
    twfReleaseObservedLine(line);

    line = ep->line;
    lineRef(line);
    ls   = lineGetState(line, f.listener);
    item = ls->idle_handle;
    wloopEnterOperation();
    twfSubmitWhileBusy(NULL, f.next, line, true, queueDatagram, ls);
    tunnelHoldUpstreamInput(f.next, line);
    wloopLeaveOperation(f.env.loop);
    twfRequire(linePayloadParked(line, true), "no datagram parked at expiry");
    localidletableTestSetNowMS(item->table, item->expire_at_ms);
    localidletableTestRunExpiry(item->table);
    twfRequire(! lineIsAlive(line) && f.accepted_finish_calls == 1 && ep->line == NULL,
               "blocked dynamic peer survived expiry or emitted Finish");
    twfReleaseObservedLine(line);
    f.provider.close(f.listener, result.handle);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}

static void testStaticWriteReceipts(void)
{
    twfSetCase("static cross-worker UDP writes refresh only the sending association on actual success");
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBuffer, kTwfDefaultSmallBufferSize);
    twfRequire(socketmanagerCreate() != NULL, "static listener receipt manager");
    activitySetup();
    twf_trace_t trace    = {0};
    tunnel_t   *listener = tunnelCreate(NULL, 0, sizeof(udplistener_lstate_t));
    tunnel_t   *next     = twfCreateNextTunnel(&trace);
    twfRequire(listener && next, "static listener tunnels");
    listener->fnPayloadD    = udplistenerTunnelDownstreamPayload;
    listener->fnFinishD     = udplistenerTunnelDownstreamFinish;
    listener->onLineCleanup = udplistenerLinestateDestroy;
    listener->onProtocolProgress = udplistenerProgress;
    tunnelBind(listener, next);
    tunnel_chain_t     *chain     = twfChainCreateForWorkers((tunnel_t *[]) {listener, next}, 2, false, 2);
    wio_t              *io        = activitySocket(env.loops[0], 35002);
    local_idle_table_t *tables[2] = {NULL};
    udpsock_t           socket    = {.io = io, .idle_tables = tables, .listener_fd = wioGetFD(io)};
    sockaddr_u          local     = *wioGetLocaladdrU(io);
    discard             tosSetCurrentWorker(1);
    const uint64_t      base = twfRealTimeMS() + 1;
    twfSetTimeMS(base);
    local_idle_table_t *table = udpsockGetWorkerIdleTable(&socket);
    line_t            *lines[2];
    local_idle_item_t *items[2];
    for (unsigned i = 0; i < 2; ++i)
    {
        sockaddr_u peer;
        twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", (uint16_t) (35010 + i)) == 0, "static peer");
        lines[i]                 = twfObservedLine(listener);
        udplistener_lstate_t *ls = lineGetState(lines[i], listener);
        udplistenerLinestateInitialize(ls, lines[i], listener, &socket, &peer, &local, &local);
        items[i] = ls->idle_handle =
            localidletableCreateItem(table, i + 1, ls, udplistenerOnConnectionExpire, kUdpInitExpireTime);
        twfRequire(items[i] != NULL, "static peer idle registration");
        tunnelNextUpstreamInit(listener, lines[i]);
    }
    const uint64_t initial = items[0]->expire_at_ms;
    const uint32_t refs    = twfLineRefCount(lines[1]);

    activity_error = EAGAIN;
    tunnelPrevDownstreamPayload(next, lines[1], bufferpoolGetSmallBuffer(env.pools[1]));
    twfRequire(! activity_sends && items[1]->expire_at_ms == initial && twfLineRefCount(lines[1]) == refs + 1,
               "posting a static write refreshed inactivity or lost the origin hold");
    tosPumpWorker(&env, 0);
    tosPumpWorker(&env, 1);
    twfRequire(activity_sends == 1 && items[1]->expire_at_ms == initial && twfLineRefCount(lines[1]) == refs,
               "failed empty datagram refreshed inactivity or retained a line");
    activity_error = 0;
    // The origin can collect a receipt in a turn that sampled its clock
    // before the send, or receive it later. Each worker's samples advance.
    for (unsigned i = 0; i < 2; ++i)
    {
        const uint64_t sent     = base + (i ? 30 : 20);
        const uint64_t origin   = base + (i ? 40 : 10);
        const uint64_t previous = items[1]->expire_at_ms;
        tunnelPrevDownstreamPayload(next, lines[1], bufferpoolGetSmallBuffer(env.pools[1]));
        twfSetTimeMS(sent);
        tosPumpWorker(&env, 0);
        twfRequire(activity_sends == 2 + i && items[1]->expire_at_ms == previous &&
                       twfLineRefCount(lines[1]) == refs + 1,
                   "socket worker modified a peer deadline on the remote worker");
        twfSetTimeMS(origin);
        tosPumpWorker(&env, 1);
        twfRequire(items[0]->expire_at_ms == initial && items[1]->expire_at_ms == sent + kUdpKeepExpireTime &&
                       twfLineRefCount(lines[1]) == refs,
                   "static UDP receipt did not preserve the exact send deadline for its peer");
    }
    tunnelPrevDownstreamPayload(next, lines[0], bufferpoolGetSmallBuffer(env.pools[1]));
    tosPumpWorker(&env, 0);
    localidletableTestSetNowMS(table, initial);
    localidletableTestRunExpiry(table);
    twfRequire(! lineIsAlive(lines[0]) && lineIsAlive(lines[1]) && trace.next_finish == 1 &&
                   twfLineRefCount(lines[0]) == 2,
               "expiry lost peer isolation or canceled a transferred receipt");
    tosPumpWorker(&env, 1);
    twfRequire(twfLineRefCount(lines[0]) == 1 && localidletableGetItemCount(table) == 1,
               "late success recreated an expired peer or leaked its line");
    twfReleaseObservedLine(lines[0]);

    const uint64_t active = items[1]->expire_at_ms;
    localidletableTestSetNowMS(table, active - 1);
    workerMessagesCloseAdmission(&env.workers[1]);
    tunnelPrevDownstreamPayload(next, lines[1], bufferpoolGetSmallBuffer(env.pools[1]));
    tosPumpWorker(&env, 0);
    twfRequire(activity_sends == 5 && items[1]->expire_at_ms == active && twfLineRefCount(lines[1]) == refs,
               "refused receipt leaked an origin hold or refreshed the timer");
    discard tosSetCurrentWorker(0);
    workerMessagesCloseAdmission(&env.workers[0]);
    discard tosSetCurrentWorker(1);
    tunnelPrevDownstreamPayload(next, lines[1], bufferpoolGetSmallBuffer(env.pools[1]));
    twfRequire(activity_sends == 5 && items[1]->expire_at_ms == active && twfLineRefCount(lines[1]) == refs,
               "a refused post affected the live association");
    socketmanagerDrainUdpSocketForWorker(&socket, 1);
    twfReleaseObservedLine(lines[1]);
    twfSetTimeMS(0);
    discard tosSetCurrentWorker(0);
    wioClose(io);
    twfRequireNoLeakedBuffers();
    socketmanagerDestroy();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(listener);
    tosWorkerEnvTeardown(&env);
}
