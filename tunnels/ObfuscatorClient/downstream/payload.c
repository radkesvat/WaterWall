#include "loggers/network_logger.h"
#include "structure.h"

input_result_t obfuscatorclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    obfuscatorclient_tstate_t *ts     = tunnelGetState(t);
    const bool                 packet = tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l);
    if (ts->tls_record_header && ! packet)
    {
        obfuscatorclientDecodeStream(t, l, inputStream(input));
        return kInputReady;
    }

    sbuf_t *buf = inputTake(input);
    if (ts->tls_record_header && ! obfuscatorStripRecord(buf))
    {
        LOGW("ObfuscatorClient: malformed TLS-like packet dropped");
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    obfuscatorApplyXor(buf, ts->skip, ts->xor_key);

    if (packet)
        sbufSetRecalculateChecksum(buf, true);
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
