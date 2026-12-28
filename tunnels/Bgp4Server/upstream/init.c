#include "structure.h"

void bgp4serverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (lineSelectInputTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    bgp4server_lstate_t *ls = lineGetState(l, t);
    *ls                     = (bgp_stream_t) {.client = false};
    tunnelNextUpstreamInit(t, l);
}
