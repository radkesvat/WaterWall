#include "internal.h"

void trojanserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    trojanserverLinestateInitialize(ls, t, l, kTrojanServerLineKindClient);
}
