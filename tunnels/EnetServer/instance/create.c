#include "EnetServer/structure.h"

tunnel_t *enetserverTunnelCreate(node_t *node)
{
    return enetEndpointCreate(node, kEnetServerEndpoint, enetserverTunnelUpstreamInit, enetserverCreateApplication);
}
