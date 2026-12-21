#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    keepaliveclientLinestateInitialize(ls, l, tunnelGetChain(t)->supports_splice);
    keepaliveclientTrackLine(t, l);

    tunnelNextUpstreamInit(t, l);
}
