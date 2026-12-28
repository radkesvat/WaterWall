#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (lineSelectInputTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    *ls                          = (keepaliveserver_lstate_t) {0};

    tunnelNextUpstreamInit(t, l);
}
