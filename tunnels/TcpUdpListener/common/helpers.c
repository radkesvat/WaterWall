#include "structure.h"

#include "loggers/network_logger.h"

void tcpudplistenerValidateSource(line_t *l)
{
    // Source metadata can be rewritten. Validate its shape but always
    // return through the edge published by the child that accepted Init.
    const address_context_t *src_ctx = lineGetSourceAddressContext(l);
    const address_context_transport_t transport = addresscontextClassifyTransport(src_ctx);
    if (UNLIKELY(transport != kAddressContextTransportTcp && transport != kAddressContextTransportUdp))
    {
        LOGF("TcpUdpListener: expected an exact TCP or UDP source protocol on the accepted line");
        abortProgramNow(1);
    }
}

udplistener_dynamic_provider_t tcpudplistenerGetDynamicProvider(tunnel_t *t)
{
    if (t == NULL)
    {
        return (udplistener_dynamic_provider_t) {0};
    }
    tcpudplistener_tstate_t *ts = tunnelGetState(t);
    if (ts == NULL || ts->udp_listener == NULL)
    {
        return (udplistener_dynamic_provider_t) {0};
    }
    return udplistenerGetDynamicProvider(ts->udp_listener);
}
