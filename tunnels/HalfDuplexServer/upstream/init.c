#include "structure.h"
#include "tunnel_startup.h"

void halfduplexserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    *ls = (halfduplexserver_lstate_t) {.state = kHalfDuplexAwaitingIntro, .ingress_tunnel = t};

    tunnelPrevDownstreamEst(t, l);
}
