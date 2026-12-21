#include "GnsServer/structure.h"

void gnsserverTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    gnsEndpointCarrierFinish(t, line);
}
