#include "loggers/network_logger.h"
#include "structure.h"

input_result_t obfuscatorclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    obfuscatorclient_tstate_t *ts     = tunnelGetState(t);
    const bool                 packet = tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l);
    if (ts->tls_record_header && ! packet)
    {
        obfuscatorclientEncodeStream(t, l, input);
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
            LOGW("ObfuscatorClient: dropping TLS-like packet: record body exceeds protocol limit "
                 "(packet_bytes=%u, protocol_body_limit_bytes=%u)",
                 packet_bytes,
                 (unsigned) UINT16_MAX);
            return kInputReady;
        }
    }

    if (packet)
        sbufSetRecalculateChecksum(buf, true);
    tunnelNextUpstreamPayload(t, l, buf);
    return kInputReady;
}
