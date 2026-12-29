#include "internal.h"
#include "tunnel_startup.h"

void vlessserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    vlessserverLinestateInitialize(lineGetState(l, t), t, l, kVlessServerLineKindClient);
}
