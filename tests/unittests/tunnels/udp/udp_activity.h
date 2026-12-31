#pragma once

#include "fixtures/controlled_clock.h"

/*
 * Datagram activity fixtures. A datagram socketpair supplies a real WIO and
 * watcher without binding a service port. Inject only the datagram send result.
 * The ordinary connector and dynamic-endpoint cases still open real sockets.
 */
static unsigned activity_sends;
static int      activity_error;

static udp_send_result_t activitySend(const sbuf_t *buf)
{
    ++activity_sends;
    return (udp_send_result_t) {.bytes = activity_error ? -1 : (int) sbufGetLength(buf), .error = activity_error};
}

static void activitySetup(void)
{
    activity_error       = 0;
    activity_sends       = 0;
    udp_test_send_result = activitySend;
}

/* A consumer can request a close from another line while it still owns
 * earlier work. Its pressure survives until that queued close can run. */
typedef struct
{
    tunnel_t *owner;
    line_t   *target;
} udp_pending_close_t;

static void closeHeldPeer(void *arg)
{
    udp_pending_close_t *request = arg;
    tunnelCloseFrom(request->owner, request->target);
}

static void queueHeldClose(tunnel_t *owner, tunnel_t *source, line_t *line, bool up)
{
    tunnelHoldInput(owner, line, up);
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    if (up)
        tunnelNextUpstreamPayload(source, line, buf);
    else
        tunnelPrevDownstreamPayload(source, line, buf);
    twfRequire(linePayloadParked(line, up), "arrival missed the held consumer");
    line_t                *other   = twfObservedLine(owner);
    udp_pending_close_t    request = {owner, line};
    tunnel_drain_t         wait    = {0};
    twfRequire(tunnelRetainDrain(owner, other, &wait) && tunnelRunDrain(&wait, closeHeldPeer, &request),
               "failed to request the sibling close");
    tunnelCloseFrom(owner, other);
    twfReleaseObservedLine(other);
    twfRequire(lineHasCloseDeadline(line) && lineCanStartWork(line, source) && tunnelConsumerPaused(source, line, up),
               "UDP close did not wait for the paused peer");
}
