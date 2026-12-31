#include "ConnectionStripeClient/interface.h"
#include "ConnectionStripeCommon/stripe.h"

static line_t *connectionstripeclientCreateTransport(tunnel_t *t, line_t *application)
{
    line_t *lane = lineCreateForTunnel(t, lineGetWID(application));
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(lane), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(lane), IP_PROTO_TCP);
    return lane;
}

tunnel_t *connectionstripeclientTunnelCreate(node_t *node)
{
    tunnel_t *t = connectionstripeCreate(node, kSessionCarrier, connectionstripeclientCreateTransport);
    if (! t)
        return NULL;
    t->startup.provides = kStartupPayload; // Each member sends JOIN without waiting for Est.
    return t;
}
