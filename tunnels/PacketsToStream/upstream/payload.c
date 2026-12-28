#include "structure.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"
#include "net/tunnel_admission.h"

void packetstostreamTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    /* Consume this packet's request before stream creation or any drop. */
    const bool                recalculate_checksum = packettunnelTakeChecksumRequest(buf);
    packetstostream_lstate_t *ls                   = lineGetState(l, t);
    line_t                   *stream_line;
    bool                      created;

    stream_line = packetstostreamEnsureOutputLine(t, l, ls, &created);

    if (stream_line == NULL || ls->paused || tunnelConsumerPaused(t, stream_line, true) ||
        sbufGetLength(buf) > kMaxAllowedPacketLength)
    {
        lineReuseBuffer(l, buf);
        goto settled;
    }

    if (recalculate_checksum)
    {
        discard calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf));
    }

    // The wire format is now a raw concatenation of IPv4 packets; the peer recovers boundaries
    // from each packet's IPv4 total-length field. Drop anything that is not a self-consistent
    // IPv4 packet (this also drops IPv6) so we never feed the peer unframable bytes.
    if (UNLIKELY(! packetstostreamIsForwardableIpv4Packet(buf)))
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
        return;
    }
settled:
    if (created && ! ls->paused)
        packetstostreamResumePacketSource(t, l, ls);
}
