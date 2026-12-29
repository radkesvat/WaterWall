#include "structure.h"
#include "tunnel_startup.h"

void obfuscatorserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    /* Packet lines carry no per-connection receive state. */
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l) &&
        tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    tunnelNextUpstreamInit(t, l);
}
