#include "structure.h"
#include "tunnel_startup.h"

void encryptionclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportBoth) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    tunnelNextUpstreamInit(t, l);
}
