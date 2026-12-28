#include "structure.h"

void sniffrouterTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    sniffrouterLinestateInitialize(ls);
    address_context_t *dest      = lineGetDestinationAddressContext(l);
    const uint8_t      transport = lineSelectInputTransport(t, l, kAddressContextTransportBoth);
    if (transport == 0)
    {
        tunnelLogTransportRefusal(t, dest, kAddressContextTransportBoth);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetTransportOffer(dest, transport);

    // With no routes we can start a server-first protocol immediately.
    const sniffrouter_tstate_t *ts = tunnelGetState(t);
    if (ts->routes_count == 0)
    {
        sniffrouterCommitRoute(t, l, ls, NULL);
    }
}
