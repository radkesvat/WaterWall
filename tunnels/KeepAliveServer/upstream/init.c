#include "structure.h"
#include "tunnel_startup.h"

void keepaliveserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    *ls                          = (keepaliveserver_lstate_t) {0};

    tunnelNextUpstreamInit(t, l);
}
