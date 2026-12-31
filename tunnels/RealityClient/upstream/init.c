#include "structure.h"

void realityclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    realityclient_lstate_t *ls = lineGetState(l, t);
    realityclientLinestateInitialize(ls);
    tunnelRequireControlInput(t, l, false, true);
    tunnelStartupHold(t, l);

    tunnelNextUpstreamInit(t, l);
}
