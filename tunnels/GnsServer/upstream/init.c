#include "GnsCommon/endpoint.h"
#include "GnsServer/interface.h"

void gnsserverTunnelUpstreamInit(tunnel_t *t, line_t *carrier)
{
    /* Borrow the UDP source's line. Only a successful handshake opens a service. */
    if (! gnsEndpointPrepareInit(t, carrier, kAddressContextTransportUdp) || ! gnsEndpointStartServer(t, carrier))
        tunnelCloseFrom(t, carrier);
}
