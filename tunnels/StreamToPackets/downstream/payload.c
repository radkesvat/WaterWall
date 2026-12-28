#include "structure.h"

#include "loggers/network_logger.h"

/*
 * One return packet arriving from the packet chain on worker packet line @p l.
 *
 * The return carrier is chosen per inner flow by rendezvous hashing over the
 * active, unpaused stream lines of the current source generation, so it need not
 * be the line the forward packet arrived on. While that pool is unchanged, the
 * symmetric flow hash keeps one flow on one line.
 */
input_result_t streamtopacketsTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t    *buf                  = inputTake(input);
    const bool recalculate_checksum = packettunnelTakeChecksumRequest(buf);
    uint64_t   flow_hash            = 0;

    // Complete any requested repair before the packet leaves its worker.
    if (UNLIKELY(! streamtopacketsIsForwardableIpv4Packet(buf) ||
                 (recalculate_checksum && ! calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf)))))
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    if (UNLIKELY(! deviceFlowAffinityHash(sbufGetRawPtr(buf), sbufGetLength(buf), &flow_hash)))
    {
        LOGW("StreamToPackets: dropping a return packet whose inner flow could not be hashed");
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    streamtopackets_selected_line_t selected;

    if (! streamtopacketsSelectReturnLine(t, flow_hash, &selected))
    {
        // No active, unpaused line of the current source: candidates, paused,
        // stale-generation and foreign-source lines are never used as a fallback.
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    if (lineIsOnCurrentWorker(selected.line))
    {
        // The same validated delivery routine as the queued path: being on the
        // right worker is not a reason to skip a check.
        streamtopacketsDeliverSelectedWrite(t, selected.line, selected.line_id, selected.generation, buf);
        lineUnref(selected.line);
        return kInputReady;
    }

    streamtopacketsQueueSelectedWrite(t, &selected, buf);
    return kInputReady;
}
