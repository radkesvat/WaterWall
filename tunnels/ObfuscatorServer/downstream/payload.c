#include "loggers/network_logger.h"
#include "structure.h"

input_result_t obfuscatorserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    obfuscatorserver_tstate_t *ts     = tunnelGetState(t);
    const bool                 packet = tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l);
    if (ts->tls_record_header && ! packet)
    {
        obfuscatorserverEncodeStream(t, l, input);
        return kInputReady;
    }

    sbuf_t *buf = inputTake(input);
    obfuscatorApplyXor(buf, ts->skip, ts->xor_key);
    if (ts->tls_record_header)
    {
        const uint32_t packet_bytes = sbufGetLength(buf);
        buf = obfuscatorWrapRecord(lineGetBufferPool(l), buf);
        if (! buf)
        {
            LOGW("ObfuscatorServer: dropping TLS-like packet: record body exceeds protocol limit "
                 "(packet_bytes=%u, protocol_body_limit_bytes=%u)",
                 packet_bytes,
                 (unsigned) UINT16_MAX);
            return kInputReady;
        }
    }

    if (packet)
        sbufSetRecalculateChecksum(buf, true);
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
