/*
 * Covers: udp splice fixture; the explicit inputs, callbacks and expected results below define this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and cleanup;
 * this header has no independent CTest entry.
 * Cases: the explicit main/fixture operations and boundary vectors below
 * Checks: populate adapter private pipe
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network or
 * application-throughput behavior.
 * CTest: owning suite registration in tests/cmake/native/; this is a helper/conditional source, not a
 * separate selectable test
 */
#pragma once
#include "splice_buffer.h"
#include "udp_send.h"
#if defined(OS_LINUX)
/* Exercise owner cleanup independently of the sender's current implementation. */
static bool udp_test_retire_send;
static udp_send_result_t (*udp_test_send_result)(const sbuf_t *buf);
static void (*udp_test_send_observer)(buffer_pool_t *pool);
udp_send_result_t __real_udpSendBuffer(int fd, buffer_pool_t *pool, sbuf_t *buf, const sockaddr_u *peer,
                                       bool retry_eintr);
udp_send_result_t __wrap_udpSendBuffer(int fd, buffer_pool_t *pool, sbuf_t *buf, const sockaddr_u *peer,
                                       bool retry_eintr);
udp_send_result_t __wrap_udpSendBuffer(int fd, buffer_pool_t *pool, sbuf_t *buf, const sockaddr_u *peer,
                                       bool retry_eintr)
{
    if (udp_test_send_observer != NULL)
        udp_test_send_observer(pool);
    if (udp_test_retire_send)
    {
        udp_test_retire_send = false;
        return (udp_send_result_t) {.bytes = -1, .error = EIO, .retire = true};
    }
    if (udp_test_send_result != NULL)
        return udp_test_send_result(buf);
    return __real_udpSendBuffer(fd, pool, buf, peer, retry_eintr);
}
#endif

#if WW_HAVE_SPLICE
static sbuf_t *udpTestSplicePayload(buffer_pool_t *pool)
{
    sbuf_t *buf = bufferpoolGetSpliceBuffer(pool);
    twfRequire(buf != NULL, "allocate adapter splice fixture");
    static const char        body[]   = "pipe-backed datagram";
    splice_buffer_metadata_t metadata = sbufSpliceMetadata(buf);
    twfRequire(write(metadata.pipefd[1], body, sizeof(body)) == sizeof(body), "populate adapter private pipe");
    buf->capacity = buf->initial_headroom + sizeof(body);
    sbufSetLength(buf, sizeof(body));
    return buf;
}
#endif
