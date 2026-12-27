#pragma once
#include "udp_activity.h"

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
    tunnelNextUpstreamPause(f.prev, a);
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&f, ""));
    tunnelNextUpstreamResume(f.prev, a);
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
    tunnelBlockDownstreamPayload(f.prev, b);
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&f, "park"));
    localidletableTestSetNowMS(table, lb->idle_handle->expire_at_ms);
    localidletableTestRunExpiry(table);
    twfRequire(! lineIsAlive(b) && f.finish_calls == 1 && ! ts->worker_pools[0].v4_sockets,
               "blocked UDP expiry failed to abort exactly its own line");
    twfReleaseObservedLine(b);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}
