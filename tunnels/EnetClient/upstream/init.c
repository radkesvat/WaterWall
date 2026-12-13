#include "EnetClient/structure.h"

void enetclientTunnelUpStreamInit(tunnel_t *t, line_t *application)
{
    if (! enetEndpointPrepareInit(t, application))
    {
        tunnelPrevDownStreamFinish(t, application);
        return;
    }

    /* Borrow the application line and create the UDP carrier on the same worker. */
    line_t *carrier = lineCreateForTunnel(t, lineGetWID(application));
    lineCopyContext(carrier, application);
    if (linePrefersOrdinaryReadUpstream(application))
    {
        linePreferOrdinaryReadUpstream(carrier);
    }
    if (linePrefersOrdinaryReadDownstream(application))
    {
        linePreferOrdinaryReadDownstream(carrier);
    }
    if (lineIsFallback(application))
    {
        lineMarkFallback(carrier);
    }
    if (lineHasPeerWriteShutdown(application))
    {
        lineMarkPeerWriteShutdown(carrier);
    }

    /* The UDP adapter selects the ENet peer independently of the application's destination. */
    address_context_t *destination = lineGetDestinationAddressContext(carrier);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(carrier), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    addresscontextSetDestinationPinned(destination, false);
    addresscontextSetResolverDns(destination, false);

    if (! enetEndpointStartClient(t, application, carrier))
    {
        /* No association was published and no outward callback ran. */
        lineDestroy(carrier);
        tunnelPrevDownStreamFinish(t, application);
    }
    /* Successful attachment may already have closed either line through reentrant Init. */
}
