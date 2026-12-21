#include "GnsServer/structure.h"

void gnsserverTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    gnsEndpointSetApplicationPaused(t, line, false);
}
