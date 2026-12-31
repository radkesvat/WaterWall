#include "APIServer/structure.h"
#include "tunnel_startup.h"

void apiserverUpstreamInit(tunnel_t *t, line_t *line)
{
    if (tunnelSelectAndPublishTransport(t, line, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, line);
        return;
    }

    if (! apiserverLinestateInitialize(t, line))
    {
        tunnelCloseFrom(t, line);
        return;
    }
    apiserver_lstate_t *ls = lineGetState(line, t);
    if (! apiserverArmTimer(ls))
    {
        tunnelCloseFrom(t, line);
        return;
    }
    tunnelPrevDownstreamEst(t, line);
}
