#include "GnsClient/structure.h"

void gnsclientTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    gnsEndpointSetApplicationPaused(t, line, true);
}
