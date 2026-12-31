#include "GnsClient/interface.h"
#include "GnsCommon/endpoint.h"

void gnsclientTunnelUpstreamInit(tunnel_t *t, line_t *application)
{
    if (! gnsEndpointPrepareInit(t, application, kAddressContextTransportTcp))
    {
        tunnelCloseFrom(t, application);
        return;
    }

    line_t *carrier = lineCreateForTunnel(t, lineGetWID(application));
    gnsEndpointCopyCompanionContext(carrier, application, IP_PROTO_UDP);
    /* The UDP adapter routes this carrier independently of the application's destination. */
    address_context_t *destination = lineGetDestinationAddressContext(carrier);
    addresscontextSetDestinationPinned(destination, false);
    addresscontextSetResolverDns(destination, false);

    if (! gnsEndpointStartClient(t, application, carrier))
    {
        tunnelCloseFrom(t, carrier);
        tunnelCloseFrom(t, application);
    }
}
