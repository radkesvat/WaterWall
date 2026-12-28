#pragma once
#include "fixtures/payload_gate.h"
#include "udp_activity.h"

static void testPausedConnectorReadAtDeadline(void)
{
    twfSetCase("a paused UDP reply checks its own line deadline before the next sweep");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
    activitySetup();
    line_t                *line  = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t                *peer  = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    udpconnector_lstate_t *ls    = lineGetState(line, f.connector);
    udpconnector_lstate_t *other = lineGetState(peer, f.connector);
    twfRequire(ls->fixed_binding->socket == other->fixed_binding->socket, "expected a shared UDP socket");
    wio_t *io = ls->fixed_binding->socket->io;
    wioSetPeerAddr(io, &ls->peer_addr.sa, sockaddrLen(&ls->peer_addr));
    queueHeldClose(f.prev, f.connector, line, false);
    wloopEnterOperation();
    twfSetTimeMS(line->close_deadline_ms);
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&f, ""));
    twfRequire(line->aborting && ! f.payload_calls, "paused UDP reply missed the closing deadline");
    twfSetTimeMS(0);
    wloopLeaveOperation(f.env.loop);
    twfReleaseObservedLine(line);
    twfRequire(lineCanStartWork(peer, f.connector) && other->fixed_binding->socket->io == io && wioIsOpened(io),
               "expiry retired the shared UDP socket");
    closeFixtureLine(f.prev, peer);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}

static void testConnectorActivity(void)
{
    twfSetCase("UDP connector empty success, failed send, read Pause and independent expiry");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
    activitySetup();
    udpconnector_tstate_t *ts    = tunnelGetState(f.connector);
    local_idle_table_t    *table = udpconnectorTryEnsureWorkerIdleTable(&ts->worker_pools[0]);
    localidletableTestSetNowMS(table, 100);
    line_t                *a  = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t                *b  = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    udpconnector_lstate_t *la = lineGetState(a, f.connector);
    udpconnector_lstate_t *lb = lineGetState(b, f.connector);
    wio_t                 *io = la->fixed_binding->socket->io;
    twfRequire(la->fixed_binding->socket == lb->fixed_binding->socket && wioIsOpened(io),
               "peers did not share the activity WIO");
    const uint64_t initial = 100 + kUdpInitExpireTime;
    twfRequire(la->idle_handle->expire_at_ms == initial && lb->idle_handle->expire_at_ms == initial,
               "UDP connector has no initial deadline");
    localidletableTestSetNowMS(table, 200);
    activity_error = EAGAIN;
    tunnelNextUpstreamPayload(f.prev, a, makeDatagram(&f, ""));
    activity_error = EIO;
    tunnelNextUpstreamPayload(f.prev, b, makeDatagram(&f, "discard"));
    activity_error = 0;
    twfRequire(activity_sends == 2 && la->idle_handle->expire_at_ms == initial &&
                   lb->idle_handle->expire_at_ms == initial,
               "transient or permanent UDP loss refreshed inactivity");
    tunnelNextUpstreamPayload(f.prev, b, makeDatagram(&f, ""));
    twfRequire(activity_sends == 3 && la->idle_handle->expire_at_ms == initial &&
                   lb->idle_handle->expire_at_ms == 200 + kUdpKeepExpireTime,
               "empty send missed the correct peer");

    wioSetPeerAddr(io, &la->peer_addr.sa, sockaddrLen(&la->peer_addr));
    tunnelHoldDownstreamInput(f.prev, a);
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&f, ""));
    tunnelReleaseDownstreamInput(f.prev, a);
    twfRequire(! f.payload_calls && la->idle_handle->expire_at_ms == initial,
               "paused input counted as accepted UDP activity");
    localidletableTestSetNowMS(table, initial);
    localidletableTestRunExpiry(table);
    twfRequire(! lineIsAlive(a) && lineIsAlive(b) && f.finish_calls == 1 && wioIsOpened(io),
               "idle peer expiry stopped the shared socket");
    twfReleaseObservedLine(a);

    wioSetPeerAddr(io, &lb->peer_addr.sa, sockaddrLen(&lb->peer_addr));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&f, ""));
    twfRequire(f.payload_calls == 1 && f.last_payload_line == b && f.last_payload_len == 0 &&
                   lb->idle_handle->expire_at_ms == initial + kUdpKeepExpireTime,
               "empty accepted reply missed its deadline");
    twf_payload_gate_t gate = {0};
    twfParkPayload(&gate, f.prev, b, false);
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&f, "park"));
    localidletableTestSetNowMS(table, lb->idle_handle->expire_at_ms);
    localidletableTestRunExpiry(table);
    twfRequire(! lineIsAlive(b) && f.finish_calls == 1 && ! ts->worker_pools[0].v4_sockets,
               "blocked UDP expiry failed to abort exactly its own line");
    twfReleaseObservedLine(b);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}
