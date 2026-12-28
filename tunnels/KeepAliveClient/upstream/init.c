#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (lineSelectInputTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    *ls                          = (keepaliveclient_lstate_t) {.line = l};
    keepaliveclientTrackLine(t, l);

    tunnelNextUpstreamInit(t, l);
}
