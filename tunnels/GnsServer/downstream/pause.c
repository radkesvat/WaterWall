#include "GnsServer/structure.h"

void gnsserverTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    gnsEndpointSetApplicationPaused(t, line, true);
}
