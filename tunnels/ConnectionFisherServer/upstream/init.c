#include "structure.h"

void connectionfisherserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    connectionfisherserverLinestateInitialize(lineGetState(l, t));
}
