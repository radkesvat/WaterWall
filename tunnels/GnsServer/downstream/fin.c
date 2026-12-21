#include "GnsServer/structure.h"

void gnsserverTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    gnsEndpointApplicationFinish(t, line);
}
