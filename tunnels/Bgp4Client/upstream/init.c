#include "structure.h"
#include "tunnel_startup.h"

void bgp4clientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    bgp4client_lstate_t *ls = lineGetState(l, t);
    *ls                     = (bgp_stream_t) {.client = true};
    tunnelNextUpstreamInit(t, l);
}
