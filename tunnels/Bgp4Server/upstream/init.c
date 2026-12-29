#include "structure.h"
#include "tunnel_startup.h"

void bgp4serverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    bgp4server_lstate_t *ls = lineGetState(l, t);
    *ls                     = (bgp_stream_t) {.client = false};
    tunnelNextUpstreamInit(t, l);
}
