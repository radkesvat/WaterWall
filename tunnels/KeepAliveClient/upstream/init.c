#include "structure.h"
#include "tunnel_startup.h"

void keepaliveclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    *ls                          = (keepaliveclient_lstate_t) {.line = l};
    keepaliveclientTrackLine(t, l);

    tunnelNextUpstreamInit(t, l);
}
