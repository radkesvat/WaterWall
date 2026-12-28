#include "structure.h"

#include "loggers/network_logger.h"

void udpovertcpserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (lineSelectInputTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }

    udpovertcpserver_lstate_t *ls = lineGetState(l, t);
    *ls                           = (udpovertcpserver_lstate_t) {0};

    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    tunnelNextUpstreamInit(t, l);
}
