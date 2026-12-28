#include "structure.h"

#include "loggers/network_logger.h"

void speedtestserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    speedtestserverLinestateInitialize(ls, t);
    address_context_t *destination = lineGetDestinationAddressContext(l);
    const uint8_t      transport   = lineSelectInputTransport(t, l, kAddressContextTransportBoth);
    if (transport == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportBoth);
        tunnelCloseFrom(t, l);
        return;
    }
    ls->mode = transport == kAddressContextTransportUdp ? kSpeedTestServerModeUdp : kSpeedTestServerModeTcp;
    addresscontextSetTransportOffer(destination, transport);

    tunnelPrevDownstreamEst(t, l);
}
