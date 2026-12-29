#include "structure.h"
#include "tunnel_startup.h"

void sniffrouterTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    sniffrouterLinestateInitialize(ls);
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportBoth) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    // With no routes we can start a server-first protocol immediately.
    const sniffrouter_tstate_t *ts = tunnelGetState(t);
    if (ts->routes_count == 0)
    {
        sniffrouterCommitRoute(t, l, ls, NULL);
    }
}
