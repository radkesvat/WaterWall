#include "GnsClient/interface.h"
#include "GnsCommon/endpoint.h"

tunnel_t *gnsclientTunnelCreate(node_t *node)
{
    return gnsEndpointCreate(node, kSessionCarrier, gnsclientTunnelUpstreamInit, NULL);
}
