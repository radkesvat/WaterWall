#include "structure.h"

#include "loggers/network_logger.h"

void connectionfisherserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (lineSelectInputTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    connectionfisherserverLinestateInitialize(lineGetState(l, t));
}
