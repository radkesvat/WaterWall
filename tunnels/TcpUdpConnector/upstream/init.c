#include "structure.h"

void tcpudpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    tunnel_t *entry = tcpudpconnectorSelectUpstreamTunnel(t, l);
    if (entry == NULL)
    {
        tunnelLogTransportRefusal(t, lineGetDestinationAddressContext(l), kAddressContextTransportBoth);
        tunnelCloseFrom(t, l);
        return;
    }

    lineResolveInputTransport(t, l, addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)));
    tunnelSelectUpstreamInit(t, l, entry);
}
