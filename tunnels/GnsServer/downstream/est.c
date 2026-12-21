#include "GnsServer/structure.h"

void gnsserverTunnelDownstreamEst(tunnel_t *t, line_t *line)
{
    gnsEndpointApplicationEst(t, line);
}
