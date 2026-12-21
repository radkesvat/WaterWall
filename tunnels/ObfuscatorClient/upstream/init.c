#include "structure.h"

void obfuscatorclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    /* Packet lines carry no per-connection receive state. */
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
    {
        address_context_t *destination = lineGetDestinationAddressContext(l);
        if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
        {
            tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
            tunnelCloseFrom(t, l, NULL);
            return;
        }
        addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);
        obfuscatorclientLinestateInitialize(lineGetState(l, t), l);
    }
    tunnelNextUpstreamInit(t, l);
}
