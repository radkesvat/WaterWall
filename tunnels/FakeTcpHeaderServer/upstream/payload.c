#include "structure.h"

#include "loggers/network_logger.h"

input_result_t faketcpheaderserverUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    assert(lineIsOnCurrentWorker(l));
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    faketcpheaderserver_tstate_t *state = tunnelGetState(t);

    const faketcpheader_wire_result_t result = faketcpheaderWireDecode(&state->wire, kFakeTcpHeaderWireServer, buf);
    if (result != kFakeTcpHeaderWireOk)
    {
        if (atomicLogRateLimiterShouldLog(&state->drop_log_limiter, kFakeTcpHeaderServerDropLogIntervalMs))
        {
            LOGE("FakeTcpHeaderServer: dropping incoming carrier: %s (packet-bytes=%zu, max-carrier-bytes=%u)",
                 faketcpheaderWireResultName(result),
                 sbufGetLength(buf) + faketcpheaderWireEncryptionOverhead(&state->wire),
                 (unsigned int) kFakeTcpHeaderWireMaxCarrierLength);
        }
        lineReuseBuffer(l, buf);
        return kInputReady;
    }

    tunnelNextUpstreamPayload(t, l, buf);
    return kInputReady;
}
