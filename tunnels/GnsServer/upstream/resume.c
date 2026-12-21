#include "GnsServer/structure.h"

void gnsserverTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    gnsEndpointSetCarrierPaused(t, line, false);
}
