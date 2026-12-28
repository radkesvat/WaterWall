#include "structure.h"

#include "loggers/network_logger.h"

void udpovertcpclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (lineSelectInputTransport(t, l, kAddressContextTransportUdp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportUdp);
        tunnelCloseFrom(t, l);
        return;
    }

    udpovertcpclient_lstate_t *ls = lineGetState(l, t);
    *ls                           = (udpovertcpclient_lstate_t) {0};

    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    tunnelNextUpstreamInit(t, l);
}
