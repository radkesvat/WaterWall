#include "EnetClient/interface.h"
#include "EnetCommon/endpoint.h"

tunnel_t *enetclientTunnelCreate(node_t *node)
{
    return enetEndpointCreate(node, kEnetClientEndpoint, enetclientTunnelUpstreamInit, NULL);
}
