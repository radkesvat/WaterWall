#include "EnetCommon/endpoint.h"
#include "EnetServer/interface.h"

tunnel_t *enetserverTunnelCreate(node_t *node)
{
    return enetEndpointCreate(node, kSessionApplication, enetserverTunnelUpstreamInit, enetserverCreateApplication);
}
