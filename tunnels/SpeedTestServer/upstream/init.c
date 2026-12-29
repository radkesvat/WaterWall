#include "structure.h"
#include "tunnel_startup.h"

void speedtestserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    speedtestserverLinestateInitialize(ls, t);
    const uint8_t transport = tunnelSelectAndPublishTransport(t, l, kAddressContextTransportBoth);
    if (transport == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    ls->mode = transport == kAddressContextTransportUdp ? kSpeedTestServerModeUdp : kSpeedTestServerModeTcp;

    tunnelPrevDownstreamEst(t, l);
}
