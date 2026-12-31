#include "structure.h"
#include "tunnel_startup.h"

void streamfragmenterTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    streamfragmenterLinestateInitialize(lineGetState(l, t), t, l);
    tunnelNextUpstreamInit(t, l);
    streamfragmenterTryTransparent(t, l);
}
