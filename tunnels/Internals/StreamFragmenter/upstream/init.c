#include "structure.h"

void streamfragmenterTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    streamfragmenterLinestateInitialize(lineGetState(l, t), t, l);
    tunnelNextUpstreamInit(t, l);
    streamfragmenterTryTransparent(t, l);
}
