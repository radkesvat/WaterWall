#include "structure.h"

void realityclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    realityclient_lstate_t *ls = lineGetState(l, t);
    realityclientLinestateInitialize(ls, lineGetBufferPool(l));
    tunnelRequireControlInput(t, l, false, true);
    tunnelStartupHold(t, l);

    tunnelNextUpstreamInit(t, l);
}
