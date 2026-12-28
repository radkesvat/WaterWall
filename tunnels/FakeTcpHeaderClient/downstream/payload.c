#include "structure.h"

#include "loggers/network_logger.h"

input_result_t faketcpheaderclientDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    assert(lineIsOnCurrentWorker(l));
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    faketcpheaderclient_tstate_t *state = tunnelGetState(t);

    const faketcpheader_wire_result_t result = faketcpheaderWireDecode(&state->wire, kFakeTcpHeaderWireClient, buf);
    if (result != kFakeTcpHeaderWireOk)
    {
        if (atomicLogRateLimiterShouldLog(&state->drop_log_limiter, kFakeTcpHeaderClientDropLogIntervalMs))
        {
            LOGE("FakeTcpHeaderClient: dropping incoming carrier: %s (packet-bytes=%zu, max-carrier-bytes=%u)",
                 faketcpheaderWireResultName(result),
                 sbufGetLength(buf) + faketcpheaderWireEncryptionOverhead(&state->wire),
                 (unsigned int) kFakeTcpHeaderWireMaxCarrierLength);
        }
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
