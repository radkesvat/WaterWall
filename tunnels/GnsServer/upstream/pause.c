#include "GnsServer/structure.h"

void gnsserverTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    gnsEndpointSetCarrierPaused(t, line, true);
}
