#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"
#include "net/tunnel_admission.h"

input_result_t packetstostreamTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    /* Consume this packet's request before stream creation or any drop. */
    const bool                recalculate_checksum = packettunnelTakeChecksumRequest(buf);
    packetstostream_lstate_t *ls                   = lineGetState(l, t);
    line_t                   *stream_line;
    bool                      created;

    stream_line = packetstostreamEnsureOutputLine(t, l, ls, &created);

    if (stream_line == NULL || ls->paused || tunnelConsumerPaused(t, stream_line, true))
    {
        lineReuseBuffer(l, buf);
        goto settled;
    }

    // The wire carries raw IPv4 bytes without the local repair request.
    // A valid framing length alone cannot establish that repair succeeded.
    if (UNLIKELY(! packetstostreamIsForwardableIpv4Packet(buf) ||
                 (recalculate_checksum && ! calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf)))))
    {
        lineReuseBuffer(l, buf);
        goto settled;
    }

    // The carrier belongs to another line, so this handoff waits behind
    // its Init. Queue the original packet before releasing the producer.
    tunnelNextUpstreamPayload(t, stream_line, buf);
    if (tunnelPayloadShouldYield(stream_line, true))
    {
        // A packet burst can fill the carrier before its first reply.
        // A consumer hold keeps the packet source stopped after delivery.
        ls->paused = true;
        tunnelPacketPrevDownstreamPause(t, l);
        packetstostreamResumePacketSource(t, l, ls);
        return kInputReady;
    }
settled:
    if (created && ! ls->paused)
        packetstostreamResumePacketSource(t, l, ls);
    return kInputReady;
}
