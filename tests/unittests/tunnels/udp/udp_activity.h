#pragma once

/*
 * Datagram activity fixtures. A datagram socketpair supplies a real WIO and
 * watcher without binding a service port. Inject only the datagram send result.
 * The ordinary socket-pool and dynamic-endpoint cases still open real sockets.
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
