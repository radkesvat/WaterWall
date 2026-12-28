#include "structure.h"

#include "loggers/network_logger.h"

enum
{
    kRawSocketChecksumLogIntervalMs = 5U * 1000U
};

/* Shared by every worker that writes to the raw device, so the gate is atomic. */
static atomic_log_rate_limiter_t rawsocket_checksum_failure_log;
static atomic_log_rate_limiter_t rawsocket_invalid_packet_log;

void rawsocketOnIPPacketReceived(struct capture_device_s *cdev, void *userdata, sbuf_t *buf, wid_t wid)
{
    // packet is correctly filtered based on src/dest ip since we told net filter system
    tunnel_t *t = userdata;

    if (UNLIKELY(! capturedeviceIsUp(cdev)))
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(wid), buf);
        return;
    }

    /* Validate before any logging, typed header access, or packet dispatch. */
    if (UNLIKELY(! ipv4packetviewParseExact(sbufGetRawPtr(buf), sbufGetLength(buf), NULL)))
    {
        if (atomicLogRateLimiterShouldLog(&rawsocket_invalid_packet_log, kRawSocketChecksumLogIntervalMs))
        {
            LOGW("RawSocket: dropping captured packet: expected one exact IPv4 datagram (packet_bytes=%zu)",
                 sbufGetLength(buf));
        }
        bufferpoolReuseBuffer(getWorkerBufferPool(wid), buf);
        return;
    }

    line_t *l = tunnelchainGetWorkerPacketLine(t->chain, wid);

    packettunnelLifecycleAnchorPublish(t, l, buf);
}

input_result_t rawsocketWriteStreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t             *buf   = inputTake(input);
    rawsocket_tstate_t *state = tunnelGetState(t);

    /*
     * A refused recalculation means the packet is not a shape this can checksum
     * at all - a truncated header, a length that disagrees with the buffer -
     * so it is dropped rather than sent with whatever checksum bytes it happened
     * to hold. The request belongs to this packet and is consumed before the
     * terminal repair attempt; a failed packet is discarded.
     */
    if (UNLIKELY(! packettunnelConsumeChecksumRequest(buf)))
    {
        if (atomicLogRateLimiterShouldLog(&rawsocket_checksum_failure_log, kRawSocketChecksumLogIntervalMs))
        {
            LOGW("RawSocket: dropping output packet: exact IPv4 validation or requested checksum repair failed "
                 "(packet_bytes=%zu)",
                 sbufGetLength(buf));
        }
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    if (! rawdeviceWrite(state->raw_device, buf))
    {
        lineReuseBuffer(l, buf);
    }
    return kInputReady;
}
