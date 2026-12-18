#include "internal.h"

void vlessserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    vlessserverLinestateInitialize(lineGetState(l, t), t, l, kVlessServerLineKindClient);
}
