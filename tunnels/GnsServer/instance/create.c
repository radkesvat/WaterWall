#include "GnsCommon/endpoint.h"
#include "GnsServer/interface.h"

tunnel_t *gnsserverTunnelCreate(node_t *node)
{
    return gnsEndpointCreate(node, kSessionApplication, gnsserverTunnelUpstreamInit, gnsserverCreateApplication);
}
