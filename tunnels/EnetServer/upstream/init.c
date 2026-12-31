#include "EnetCommon/endpoint.h"
#include "EnetServer/interface.h"

void enetserverTunnelUpstreamInit(tunnel_t *t, line_t *carrier)
{
    /* The UDP source owns this carrier. Its service line is created only after the ENet handshake. */
    if (! enetEndpointPrepareInit(t, carrier, kAddressContextTransportUdp) || ! enetEndpointStartServer(t, carrier))
        tunnelCloseFrom(t, carrier);
}
