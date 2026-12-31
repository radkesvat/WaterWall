#pragma once
#include "udp_activity.h"

static void testPausedConnectorReadAtDeadline(void)
{
    twfSetCase("a paused UDP reply checks its own line deadline before the next sweep");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
    line_t                *line  = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t                *peer  = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    udpconnector_lstate_t *ls    = lineGetState(line, f.connector);
    udpconnector_lstate_t *other = lineGetState(peer, f.connector);
    expectSend(&f, line, 0, 0, "request");
    queueHeldClose(f.prev, f.connector, line, false);
    wloopEnterOperation();
    twfSetTimeMS(twfCloseDeadlineMS(line));
    receiveFrom(&f, ls->v4, ls->targets->addr, "");
    twfRequire(line->aborting && ! f.payload_calls, "paused UDP reply missed the closing deadline");
    twfSetTimeMS(0);
    wloopLeaveOperation(f.env.loop);
    twfReleaseObservedLine(line);
    twfRequire(lineCanStartWork(peer, f.connector) && wioIsOpened(other->v4), "expiry retired the other UDP socket");
    closeFixtureLine(f.prev, peer);
    teardownFixture(&f);
}

static void testConnectorActivity(void)
{
    twfSetCase("UDP connector empty success, failed send, read pause and independent expiry");
    test_fixture_t f;
    setupFixtureSettings(&f, packet_settings);
    // Installing the first idle timer refreshes the loop clock. Give
    // both admissions the same timestamp even across a millisecond tick.
    const uint64_t now = twfRealTimeMS() + 1;
    twfSetTimeMS(now);
    wloopUpdateTime(f.env.loop);
    line_t *a = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t *b = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    twfSetTimeMS(0);
    udpconnector_lstate_t *la      = lineGetState(a, f.connector);
    udpconnector_lstate_t *lb      = lineGetState(b, f.connector);
    local_idle_table_t    *table   = fixtureWorker(&f)->idle_table;
    const uint64_t         initial = now + kUdpInitExpireTime;
    twfRequire(la->idle_handle->expire_at_ms == initial && lb->idle_handle->expire_at_ms == initial &&
                   la->idle_handle->hash != lb->idle_handle->hash,
               "UDP connector has no unique initial deadlines");
    localidletableTestSetNowMS(table, now + 100);
    activity_error = EAGAIN;
    tunnelNextUpstreamPayload(f.prev, a, makeDatagram(&f, ""));
    activity_error = EIO;
    tunnelNextUpstreamPayload(f.prev, b, makeDatagram(&f, "discard"));
    activity_error = 0;
    receiveFrom(&f, la->v4, la->targets[0].addr, "failed");
    receiveFrom(&f, lb->v4, lb->targets[0].addr, "failed");
    twfRequire(activity_sends == 2 && draw_calls == 2 && ! f.payload_calls && ! la->targets->used &&
                   ! lb->targets->used && la->idle_handle->expire_at_ms == initial &&
                   lb->idle_handle->expire_at_ms == initial,
               "transient or permanent UDP loss was retried or authorized a reply");
    expectSend(&f, b, 0, 0, "");
    const uint64_t sent = now + 100 + kUdpKeepExpireTime;
    twfRequire(activity_sends == 3 && la->idle_handle->expire_at_ms == initial && lb->idle_handle->expire_at_ms == sent,
               "empty send missed the correct peer");

    localidletableTestSetNowMS(table, now + 200);
    tunnelHoldDownstreamInput(f.prev, b);
    receiveFrom(&f, lb->v4, lb->targets->addr, "");
    tunnelReleaseDownstreamInput(f.prev, b);
    receiveFrom(&f, lb->v4, lb->targets[1].addr, "unused peer");
    twfRequire(! f.payload_calls && lb->idle_handle->expire_at_ms == sent,
               "paused input or unknown peer counted as accepted UDP activity");
    f.expiring_key = la->idle_handle->hash;
    localidletableTestSetNowMS(table, initial);
    localidletableTestRunExpiry(table);
    twfRequire(! lineIsAlive(a) && lineIsAlive(b) && f.finish_calls == 1 && wioIsOpened(lb->v4),
               "idle peer expiry stopped the surviving socket");
    twfReleaseObservedLine(a);

    expectReply(&f, b, lb->v4, lb->targets->addr, "");
    twfRequire(lb->idle_handle->expire_at_ms == initial + kUdpKeepExpireTime,
               "empty accepted reply missed its deadline");
    wloopEnterOperation();
    queueFirstReply(&f, b);
    tunnelHoldDownstreamInput(f.prev, b);
    wloopLeaveOperation(f.env.loop);
    twfRequire(linePayloadParked(b, false), "no reply parked at expiry");
    localidletableTestSetNowMS(table, lb->idle_handle->expire_at_ms);
    localidletableTestRunExpiry(table);
    twfRequire(! lineIsAlive(b) && f.finish_calls == 1 && ! fixtureWorker(&f)->head,
               "blocked UDP expiry failed to abort exactly its own line");
    twfReleaseObservedLine(b);
    teardownFixture(&f);
}
