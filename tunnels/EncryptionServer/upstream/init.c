#include "structure.h"

#include "loggers/network_logger.h"

void encryptionserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    const uint8_t      transport   = lineSelectInputTransport(t, l, kAddressContextTransportBoth);
    if (transport == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportBoth);
        tunnelCloseFrom(t, l);
        return;
    }

    addresscontextSetTransportOffer(destination, transport);
    tunnelNextUpstreamInit(t, l);
}
