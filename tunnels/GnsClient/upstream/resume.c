#include "GnsClient/structure.h"

void gnsclientTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    gnsEndpointSetApplicationPaused(t, line, false);
}
