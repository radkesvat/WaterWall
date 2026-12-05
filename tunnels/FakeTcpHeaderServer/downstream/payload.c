#include "structure.h"

#include "loggers/network_logger.h"

void faketcpheaderserverDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    assert(lineIsOnCurrentWorker(l));
    assert(tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l));
    faketcpheaderserver_tstate_t *state = tunnelGetState(t);

    const faketcpheader_wire_result_t result =
        faketcpheaderWireEncode(&state->wire,
                                faketcpheaderWireStateCount(&state->wire) != 0 ? state->values : NULL,
                                kFakeTcpHeaderWireServer,
                                buf);
    if (result != kFakeTcpHeaderWireOk)
    {
        if (atomicLogRateLimiterShouldLog(&state->drop_log_limiter, kFakeTcpHeaderServerDropLogIntervalMs))
        {
            LOGE("FakeTcpHeaderServer: dropping outgoing native packet: %s (packet-bytes=%zu, max-native-bytes=%u, "
                 "overhead-bytes=%u, headroom-bytes=%zu)",
                 faketcpheaderWireResultName(result),
                 sbufGetLength(buf),
                 (unsigned int) faketcpheaderWireMaxNativeLength(&state->wire),
                 (unsigned int) faketcpheaderWireTotalOverhead(&state->wire),
                 sbufGetHeadroom(buf));
        }
        lineReuseBuffer(l, buf);
        return;
    }

    tunnelPrevDownStreamPayload(t, l, buf);
}
